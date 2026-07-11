import { Router } from "express";
import { z } from "zod";
import { prisma } from "../db/prisma.js";
import { authGuard } from "../middleware/auth.js";
import { wrap } from "../middleware/async.js";
import { chainClient } from "./chain/client.js";
import {
  createTotpSecret,
  encryptSecret,
  decryptSecret,
  generateTotpQrUrl,
  verifyTotpToken,
  createRecoveryCodes,
  createRecoveryCodeHash,
  randomToken,
  sha256Hex,
} from "../security.js";
import { config } from "../config.js";
import { getStore } from "../store.js";
import { verifyWalletProof, walletProofStoreKey } from "../wallet-tokens.js";
import { verifyZkAuthGroth16Proof } from "../zkp/zkauth-proof.js";
import { AppError, FactorType, FactorStatus, ZK_TOTP_TIMESTEPS } from "@blockchain-mfa/shared";

const ZKPASS_REAL_CIRCUIT_VERSION = "v1.0.0";
const ZKAUTH_CONFIRMATION_TTL_MS = 5 * 60 * 1000;
const TX_HASH_PATTERN = /^0x[0-9a-fA-F]{64}$/;

function isBlockchainFactor(type: string): boolean {
  return type === FactorType.ZkPasswordless || type === FactorType.ZkTotp;
}

async function waitForChainWrite(
  action: string,
  sendTx: () => Promise<`0x${string}` | null>,
  isApplied?: () => Promise<boolean>
): Promise<void> {
  try {
    const txHash = await sendTx();
    if (!txHash) {
      throw new AppError("BLOCKCHAIN_002", 502, `${action} did not produce a transaction hash`);
    }

    const receipt = await chainClient.waitForTx(txHash);
    if (receipt?.status === "success") return;
  } catch (err) {
    if (isApplied && await chainStateMatches(isApplied)) return;
    throw err;
  }

  if (isApplied && await chainStateMatches(isApplied)) return;
  throw new AppError("BLOCKCHAIN_002", 502, `${action} transaction failed`);
}

async function chainStateMatches(check: () => Promise<boolean>): Promise<boolean> {
  try {
    return await check();
  } catch {
    return false;
  }
}

function sameAddress(left: string | null | undefined, right: string | null | undefined): boolean {
  return Boolean(left && right && left.toLowerCase() === right.toLowerCase());
}

async function confirmWalletScopedEnrollment(input: {
  action: string;
  transactionHash?: string;
  walletAddress: string;
  registryAddress: string | null;
  isActive: () => Promise<boolean>;
}) {
  if (!input.transactionHash) {
    throw new AppError("BLOCKCHAIN_001", 422, `${input.action} transaction from the bound wallet is required`);
  }
  const receipt = await chainClient.waitForTx(input.transactionHash as `0x${string}`);
  if (
    !receipt ||
    receipt.status !== "success" ||
    !sameAddress(receipt.from, input.walletAddress) ||
    !sameAddress(receipt.to, input.registryAddress)
  ) {
    throw new AppError("BLOCKCHAIN_002", 409, `${input.action} transaction was not confirmed for the bound wallet`);
  }
  if (!await chainStateMatches(input.isActive)) {
    throw new AppError("BLOCKCHAIN_002", 409, `${input.action} is not active for the bound wallet`);
  }
}

async function toQrDataUrl(text: string): Promise<string> {
  const qrModule = await import("qrcode");
  return qrModule.default.toDataURL(text);
}

function currentTimestep(): number {
  return Math.floor(Date.now() / 30000);
}

function zkauthConfirmationKey(factorId: string): string {
  return `zkauth:enroll:${factorId}`;
}

function validateZkAuthBaseStep(baseStep: number): void {
  const now = currentTimestep();
  if (baseStep > now + 1 || baseStep + ZK_TOTP_TIMESTEPS <= now - 1) {
    throw new AppError("FACTOR_006", 400, "Invalid zkAuth baseStep");
  }
}

const totpEnrollSchema = z.object({
  label: z.string().max(50).optional(),
});

const totpConfirmSchema = z.object({
  factorId: z.string().uuid(),
  token: z.string().regex(/^\d{6}$/),
});

const zkpassEnrollSchema = z.object({
  uid: z.string().min(3).max(100),
  commitment: z.string(),
  publicKey: z.string().optional(),
  circuitVersion: z.string(),
  verifierAddress: z.string().optional(),
  walletProofToken: z.string().min(1).max(4096),
  chainTxHash: z.string().regex(TX_HASH_PATTERN).optional(),
});

const zkauthEnrollSchema = z.object({
  merkleRoot: z.string(),
  baseStep: z.number().int(),
  circuitVersion: z.string(),
  verifierAddress: z.string().optional(),
  walletProofToken: z.string().min(1).max(4096),
  chainTxHash: z.string().regex(TX_HASH_PATTERN).optional(),
}).strict();

const proofSchema = z.object({
  pi_a: z.tuple([z.string(), z.string()]),
  pi_b: z.tuple([z.tuple([z.string(), z.string()]), z.tuple([z.string(), z.string()])]),
  pi_c: z.tuple([z.string(), z.string()]),
  pub_signals: z.array(z.string()),
});

const zkauthConfirmSchema = z.object({
  factorId: z.string().uuid(),
  timestep: z.number().int(),
  proof: proofSchema,
}).strict();

function isEnrollmentBusy(status: string): boolean {
  return (
    status === FactorStatus.Active ||
    status === FactorStatus.PendingChainConfirm ||
    status === FactorStatus.PendingRevoke
  );
}

async function requireWalletProofForFactor(
  userId: string,
  walletProofToken: string,
  purpose: "enroll" | "revoke",
  req: { ip?: string; get(name: string): string | undefined }
) {
  let proof;
  try {
    proof = verifyWalletProof(walletProofToken, purpose);
  } catch {
    throw new AppError("AUTH_001", 401, `Valid ${purpose} wallet proof required`);
  }
  const ipHash = sha256Hex(req.ip ?? "unknown");
  const userAgentHash = sha256Hex(req.get("user-agent") ?? "unknown");
  if (proof.userId !== userId || proof.ipHash !== ipHash || proof.userAgentHash !== userAgentHash) {
    throw new AppError("AUTH_004", 403, "Wallet proof request context mismatch");
  }
  if (!await getStore().take(walletProofStoreKey(proof.jti))) {
    throw new AppError("AUTH_001", 401, "Wallet proof expired or consumed");
  }

  const existing = await prisma.walletBinding.findUnique({ where: { userId } });
  if (existing) {
    if (existing.address.toLowerCase() !== proof.address.toLowerCase()) {
      throw new AppError("AUTH_004", 409, "Wallet address must match the existing binding");
    }
    if (existing.status !== "active") {
      throw new AppError("AUTH_004", 409, "Wallet binding is not active");
    }
    return existing;
  }

  if (purpose === "revoke") {
    throw new AppError("AUTH_004", 409, "Active wallet binding not found");
  }

  const addressOwner = await prisma.walletBinding.findUnique({ where: { address: proof.address } });
  if (addressOwner && addressOwner.userId !== userId) {
    throw new AppError("AUTH_004", 409, "Wallet is already bound to another account");
  }
  if (addressOwner) return addressOwner;

  return prisma.walletBinding.create({
    data: {
      userId,
      address: proof.address,
      chainId: config.chainId,
      status: "active",
      confirmedAt: new Date(),
    },
  });
}

export function registerFactorRoutes(router: Router): Router {
  router.get(
    "/factors/enrollment/metadata",
    authGuard,
    wrap(async (_req, res) => {
      const requiresClientTransactions = config.isStrictBlockchainMode;
      res.json({
        chainId: config.chainId,
        requiresClientTransactions,
        ...(requiresClientTransactions
          ? {
              commitmentRegistryAddress: chainClient.registryAddresses.commitment,
              merkleRootRegistryAddress: chainClient.registryAddresses.merkleRoot,
            }
          : {}),
      });
    })
  );

  router.get(
    "/factors",
    authGuard,
    wrap(async (req, res) => {
      const factors = await prisma.factor.findMany({
        where: {
          userId: req.user!.userId,
          status: {
            in: [
              FactorStatus.Active,
              FactorStatus.Pending,
              FactorStatus.PendingChainConfirm,
              FactorStatus.PendingRevoke,
              FactorStatus.ChainFailed,
            ],
          },
        },
        orderBy: { createdAt: "desc" },
      });

      res.json({
        factors: factors.map((f) => ({
          id: f.id,
          type: f.type,
          status: f.status,
          label: f.label,
          walletBound: Boolean(f.walletBindingId),
          confirmedAt: f.confirmedAt?.toISOString() ?? null,
          createdAt: f.createdAt.toISOString(),
        })),
        mfaRequired: factors.some((f) => f.status === FactorStatus.Active),
      });
    })
  );

  router.post(
    "/factors/totp/enroll",
    authGuard,
    wrap(async (req, res) => {
      const { label } = totpEnrollSchema.parse(req.body);
      const user = await prisma.user.findUnique({
        where: { id: req.user!.userId },
      });
      if (!user) throw new AppError("AUTH_001", 404, "User not found");

      const existing = await prisma.factor.findFirst({
        where: { userId: user.id, type: FactorType.Totp },
      });

      const totpSecret = createTotpSecret();
      const encrypted = encryptSecret(totpSecret, config.appEncryptionKey);

      if (existing) {
        if (existing.status === FactorStatus.Active) {
          throw new AppError(
            "FACTOR_008",
            409,
            "Active TOTP factor already exists â€” revoke it first"
          );
        }

        await prisma.factor.update({
          where: { id: existing.id },
          data: {
            status: FactorStatus.Pending,
            revokedAt: null,
            confirmedAt: null,
            label: label ?? config.issuerName,
            secretCiphertext: encrypted.ciphertext,
            secretIv: encrypted.iv,
            secretTag: encrypted.tag,
            keySalt: encrypted.salt,
          },
        });

        const qrUrl = generateTotpQrUrl(totpSecret, user.email);
        const qrCode = await toQrDataUrl(qrUrl);

        res.status(201).json({
          factorId: existing.id,
          secret: totpSecret,
          qrCode,
        });
        return;
      }

      const factor = await prisma.factor.create({
        data: {
          userId: user.id,
          type: FactorType.Totp,
          status: FactorStatus.Pending,
          label: label ?? config.issuerName,
          secretCiphertext: encrypted.ciphertext,
          secretIv: encrypted.iv,
          secretTag: encrypted.tag,
          keySalt: encrypted.salt,
        },
      });

      const qrUrl = generateTotpQrUrl(totpSecret, user.email);
      const qrCode = await toQrDataUrl(qrUrl);

      res.status(201).json({
        factorId: factor.id,
        secret: totpSecret,
        qrCode,
      });
    })
  );

  router.post(
    "/factors/totp/confirm",
    authGuard,
    wrap(async (req, res) => {
      const { factorId, token } = totpConfirmSchema.parse(req.body);

      const factor = await prisma.factor.findUnique({
        where: { id: factorId },
      });

      if (!factor) throw new AppError("FACTOR_001", 404, "Factor not found");
      if (factor.userId !== req.user!.userId) {
        throw new AppError("FACTOR_003", 403, "Factor not owned by user");
      }
      if (factor.status !== FactorStatus.Pending) {
        throw new AppError("FACTOR_002", 400, "Factor already confirmed");
      }

      const secret = decryptSecret(
        {
          ciphertext: factor.secretCiphertext!,
          iv: factor.secretIv!,
          tag: factor.secretTag!,
          salt: factor.keySalt ?? undefined,
        },
        config.appEncryptionKey
      );

      if (!verifyTotpToken(token, secret)) {
        throw new AppError("FACTOR_004", 401, "Invalid TOTP token");
      }

      await prisma.factor.update({
        where: { id: factorId },
        data: {
          status: FactorStatus.Active,
          confirmedAt: new Date(),
        },
      });

      const recoveryCodes = createRecoveryCodes();
      await prisma.recoveryCode.createMany({
        data: await Promise.all(
          recoveryCodes.map(async (code) => ({
            userId: req.user!.userId,
            factorId,
            codeHash: await createRecoveryCodeHash(code),
          }))
        ),
      });

      res.json({
        status: "active",
        recoveryCodes,
      });
    })
  );

  router.post(
    "/factors/zkpass/enroll",
    authGuard,
    wrap(async (req, res) => {
      const { uid, commitment, publicKey, circuitVersion, verifierAddress, walletProofToken, chainTxHash } =
        zkpassEnrollSchema.parse(req.body);
      const binding = await requireWalletProofForFactor(req.user!.userId, walletProofToken, "enroll", req);

      if (config.isStrictBlockchainMode && !config.isRealZkPassProofMode) {
        throw new AppError(
          "ZK_001",
          503,
          "ZKPass proof mode must be real before enrolling in strict blockchain mode"
        );
      }

      if (
        config.isRealZkPassProofMode &&
        circuitVersion !== ZKPASS_REAL_CIRCUIT_VERSION
      ) {
        throw new AppError(
          "ZK_002",
          400,
          `Unsupported ZKPass circuitVersion for real proof mode: expected ${ZKPASS_REAL_CIRCUIT_VERSION}`
        );
      }

      if (config.isRealZkPassProofMode || config.isStrictBlockchainMode) {
        const { hasVerificationKey, isDecimalFieldElement } = await import("../zkp/passwordless.js");
        if (config.isRealZkPassProofMode && !isDecimalFieldElement(commitment)) {
          throw new AppError("ZK_002", 400, "ZKPass commitment must be a decimal field element in real proof mode");
        }
        if (!hasVerificationKey()) {
          throw new AppError("ZK_001", 503, "ZK verification key is required before enrolling ZKPass");
        }
      }

      const existing = await prisma.factor.findFirst({
        where: { userId: req.user!.userId, type: FactorType.ZkPasswordless },
      });

      const conflict = await prisma.factor.findFirst({
        where: { commitment, type: FactorType.ZkPasswordless },
      });
      if (conflict && conflict.userId !== req.user!.userId) {
        throw new AppError("ZK_004", 409, "UID already registered");
      }

      if (existing && isEnrollmentBusy(existing.status)) {
        throw new AppError(
          "FACTOR_008",
          409,
          "Active ZKPass factor already exists â€” revoke it first"
        );
      }

      const factorId = existing?.id;
      const initialStatus = chainClient.enabled
        ? FactorStatus.PendingChainConfirm
        : FactorStatus.Active;

      const factor = existing
        ? await prisma.factor.update({
            where: { id: existing.id },
            data: {
              status: initialStatus,
              confirmedAt: chainClient.enabled ? null : new Date(),
              revokedAt: null,
              label: uid,
              commitment,
              publicKey: publicKey ?? null,
              circuitVersion,
              verifierContract: verifierAddress,
              walletBindingId: binding.id,
              chainTxHash: chainTxHash ?? null,
            },
          })
        : await prisma.factor.create({
            data: {
              userId: req.user!.userId,
              type: FactorType.ZkPasswordless,
              status: initialStatus,
              confirmedAt: chainClient.enabled ? null : new Date(),
              label: uid,
              commitment,
              publicKey,
              circuitVersion,
              verifierContract: verifierAddress,
              walletBindingId: binding.id,
              chainTxHash: chainTxHash ?? null,
            },
          });

      if (chainClient.enabled) {
        try {
          const isRegistered = async () =>
            await chainClient.commitmentRegistry.verify(commitment, binding.address) === true;
          await confirmWalletScopedEnrollment({
            action: "Commitment registry enrollment",
            transactionHash: chainTxHash,
            walletAddress: binding.address,
            registryAddress: chainClient.registryAddresses.commitment,
            isActive: isRegistered,
          });
          await prisma.factor.update({
            where: { id: factor.id },
            data: {
              status: FactorStatus.Active,
              confirmedAt: new Date(),
            },
          });
        } catch (err) {
          await prisma.factor.update({
            where: { id: factor.id },
            data: {
              status: FactorStatus.ChainFailed,
              confirmedAt: null,
            },
          });
          throw err;
        }
      }

      res.status(201).json({
        factorId: factorId ?? factor.id,
        status: "active",
      });
    })
  );

  router.post(
    "/factors/zkauth/enroll",
    authGuard,
    wrap(async (req, res) => {
      const {
        merkleRoot,
        baseStep,
        circuitVersion,
        verifierAddress,
        walletProofToken,
        chainTxHash,
      } = zkauthEnrollSchema.parse(req.body);
      const binding = await requireWalletProofForFactor(req.user!.userId, walletProofToken, "enroll", req);
      const chainId = config.chainId;

      validateZkAuthBaseStep(baseStep);

      const existing = await prisma.factor.findFirst({
        where: { userId: req.user!.userId, type: FactorType.ZkTotp },
      });

      if (existing && isEnrollmentBusy(existing.status)) {
        throw new AppError(
          "FACTOR_008",
          409,
          "Active zkAuth factor already exists â€” revoke it first"
        );
      }

      const initialStatus = chainClient.enabled
        ? FactorStatus.PendingChainConfirm
        : FactorStatus.Pending;

      const factor = existing
        ? await prisma.factor.update({
            where: { id: existing.id },
            data: {
              status: initialStatus,
              confirmedAt: null,
              revokedAt: null,
              label: `zkAuth-${chainId}`,
              merkleRoot,
              treeStorageUri: null,
              circuitVersion,
              verifierContract: verifierAddress,
              secretCiphertext: null,
              secretIv: null,
              secretTag: null,
              keySalt: null,
              lastUsedStep: null,
              walletBindingId: binding.id,
              chainTxHash: chainTxHash ?? null,
            },
          })
        : await prisma.factor.create({
            data: {
              userId: req.user!.userId,
              type: FactorType.ZkTotp,
              status: initialStatus,
              confirmedAt: null,
              label: `zkAuth-${chainId}`,
              merkleRoot,
              treeStorageUri: null,
              circuitVersion,
              verifierContract: verifierAddress,
              secretCiphertext: null,
              secretIv: null,
              secretTag: null,
              keySalt: null,
              lastUsedStep: null,
              walletBindingId: binding.id,
              chainTxHash: chainTxHash ?? null,
            },
          });

      if (chainClient.enabled) {
        try {
          const isRegistered = async () =>
            await chainClient.merkleRootRegistry.verifyActiveRoot(merkleRoot, binding.address) === true;
          await confirmWalletScopedEnrollment({
            action: "Merkle root enrollment",
            transactionHash: chainTxHash,
            walletAddress: binding.address,
            registryAddress: chainClient.registryAddresses.merkleRoot,
            isActive: isRegistered,
          });
          await prisma.factor.update({
            where: { id: factor.id },
            data: { status: FactorStatus.Pending, confirmedAt: null },
          });
        } catch (err) {
          await prisma.factor.update({
            where: { id: factor.id },
            data: { status: FactorStatus.ChainFailed, confirmedAt: null },
          });
          throw err;
        }
      }

      const confirmationNonce = BigInt(`0x${randomToken(16)}`).toString();
      await getStore().set(
        zkauthConfirmationKey(factor.id),
        JSON.stringify({
          factorId: factor.id,
          root: merkleRoot,
          baseStep,
          confirmationNonce,
        }),
        ZKAUTH_CONFIRMATION_TTL_MS
      );

      res.status(201).json({
        factorId: factor.id,
        status: "pending",
        confirmationNonce,
      });
    })
  );

  router.get(
    "/factors/zkauth/tree",
    authGuard,
    wrap(async (req, res) => {
      const factor = await prisma.factor.findFirst({
        where: {
          userId: req.user!.userId,
          type: FactorType.ZkTotp,
          status: {
            in: [
              FactorStatus.Active,
              FactorStatus.Pending,
              FactorStatus.PendingChainConfirm,
              FactorStatus.ChainFailed,
            ],
          },
        },
        orderBy: { updatedAt: "desc" },
      });

      if (!factor) {
        throw new AppError("FACTOR_001", 404, "zkAuth factor not found");
      }

      res.json({
        factorId: factor.id,
        merkleRoot: factor.merkleRoot,
        storageUri: null,
      });
    })
  );

  router.post(
    "/factors/zkauth/rotate",
    authGuard,
    wrap(async (_req, _res) => {
      throw new AppError(
        "FACTOR_006",
        400,
        "zkAuth rotation requires re-enrollment"
      );
    })
  );

  router.post(
    "/factors/zkauth/confirm",
    authGuard,
    wrap(async (req, res) => {
      const { factorId, timestep, proof } = zkauthConfirmSchema.parse(req.body);

      const factor = await prisma.factor.findUnique({ where: { id: factorId } });
      if (!factor) throw new AppError("FACTOR_001", 404, "Factor not found");
      if (factor.userId !== req.user!.userId) {
        throw new AppError("FACTOR_003", 403, "Factor not owned by user");
      }
      if (factor.type !== FactorType.ZkTotp || !factor.merkleRoot) {
        throw new AppError("FACTOR_003", 403, "Invalid factor");
      }
      if (factor.status !== FactorStatus.Pending) {
        throw new AppError("FACTOR_002", 400, "Factor is not pending confirmation");
      }

      const confirmationData = await getStore().get(zkauthConfirmationKey(factorId));
      if (!confirmationData) {
        throw new AppError("AUTH_007", 410, "zkAuth confirmation expired");
      }

      const { root, baseStep, confirmationNonce } = JSON.parse(confirmationData) as {
        root: string;
        baseStep: number;
        confirmationNonce: string;
      };
      if (root !== factor.merkleRoot || timestep < baseStep || timestep >= baseStep + ZK_TOTP_TIMESTEPS) {
        throw new AppError("FACTOR_005", 401, "zkAuth proof enrollment mismatch");
      }

      const isValid = await verifyZkAuthGroth16Proof(
        proof,
        root,
        timestep,
        confirmationNonce
      );
      if (!isValid) {
        throw new AppError("FACTOR_005", 401, "Invalid zkAuth proof");
      }

      await prisma.factor.update({
        where: { id: factorId },
        data: {
          status: FactorStatus.Active,
          confirmedAt: new Date(),
          lastUsedStep: timestep,
        },
      });
      await getStore().del(zkauthConfirmationKey(factorId));

      const recoveryCodes = createRecoveryCodes();
      await prisma.recoveryCode.createMany({
        data: await Promise.all(
          recoveryCodes.map(async (code) => ({
            userId: req.user!.userId,
            factorId,
            codeHash: await createRecoveryCodeHash(code),
          }))
        ),
      });

      res.json({
        status: "active",
        recoveryCodes,
      });
    })
  );

  router.delete(
    "/factors/:id",
    authGuard,
    wrap(async (req, res) => {
      const id = req.params.id as string;
      const { walletProofToken } = z.object({
        walletProofToken: z.string().min(1).max(4096),
      }).parse(req.body);

      const factor = await prisma.factor.findUnique({ where: { id } });
      if (!factor) throw new AppError("FACTOR_001", 404, "Factor not found");
      if (factor.userId !== req.user!.userId) {
        throw new AppError("FACTOR_003", 403, "Factor not owned by user");
      }
      const binding = await requireWalletProofForFactor(
        req.user!.userId,
        walletProofToken,
        "revoke",
        req
      );
      if (factor.walletBindingId !== binding.id) {
        throw new AppError("FACTOR_003", 403, "Factor is not bound to the verified wallet");
      }

      if (chainClient.enabled && isBlockchainFactor(factor.type)) {
        const previousStatus = factor.status;
        await prisma.factor.update({
          where: { id },
          data: { status: FactorStatus.PendingRevoke },
        });

        try {
          if (factor.type === FactorType.ZkPasswordless && factor.commitment) {
            const isRevoked = async () =>
              await chainClient.commitmentRegistry.verify(factor.commitment!, binding.address) === false;
            if (!await chainStateMatches(isRevoked)) {
              await waitForChainWrite(
                "commitmentRegistry.revoke",
                () => chainClient.commitmentRegistry.revoke(factor.commitment!, binding.address),
                isRevoked
              );
            }
          } else if (factor.type === FactorType.ZkTotp && factor.merkleRoot) {
            const isRevoked = async () =>
              await chainClient.merkleRootRegistry.verifyActiveRoot(factor.merkleRoot!, binding.address) === false;
            if (!await chainStateMatches(isRevoked)) {
              await waitForChainWrite(
                "merkleRootRegistry.revokeRoot",
                () => chainClient.merkleRootRegistry.revokeRoot(factor.merkleRoot!, binding.address),
                isRevoked
              );
            }
          }

          await prisma.factor.update({
            where: { id },
            data: {
              status: FactorStatus.Revoked,
              revokedAt: new Date(),
            },
          });
        } catch (err) {
          await prisma.factor.update({
            where: { id },
            data: { status: previousStatus },
          });
          throw err;
        }
      } else {
        await prisma.factor.update({
          where: { id },
          data: {
            status: FactorStatus.Revoked,
            revokedAt: new Date(),
          },
        });
      }

      res.json({ message: "factor_revoked" });
    })
  );

  return router;
}
