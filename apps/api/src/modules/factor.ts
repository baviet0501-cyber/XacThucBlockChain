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
} from "../security.js";
import { config } from "../config.js";
import { AppError, FactorType, FactorStatus } from "@blockchain-mfa/shared";

const ZKPASS_REAL_CIRCUIT_VERSION = "v1.0.0";

function isBlockchainFactor(type: string): boolean {
  return type === FactorType.ZkPasswordless || type === FactorType.ZkTotp;
}

async function waitForChainWrite(
  action: string,
  sendTx: () => Promise<`0x${string}` | null>
): Promise<void> {
  const txHash = await sendTx();
  if (!txHash) {
    throw new AppError("BLOCKCHAIN_002", 502, `${action} did not produce a transaction hash`);
  }

  const receipt = await chainClient.waitForTx(txHash);
  if (!receipt || receipt.status !== "success") {
    throw new AppError("BLOCKCHAIN_002", 502, `${action} transaction failed`);
  }
}

async function toQrDataUrl(text: string): Promise<string> {
  const qrModule = await import("qrcode");
  return qrModule.default.toDataURL(text);
}

const totpEnrollSchema = z.object({
  label: z.string().max(50).optional(),
});

const totpConfirmSchema = z.object({
  factorId: z.string().uuid(),
  token: z.string().length(6),
});

const zkpassEnrollSchema = z.object({
  uid: z.string().min(3).max(100),
  commitment: z.string(),
  publicKey: z.string().optional(),
  circuitVersion: z.string(),
  verifierAddress: z.string().optional(),
});

const zkauthEnrollSchema = z.object({
  merkleRoot: z.string(),
  treeStorageUri: z.string(),
  treeJson: z.string().min(10).optional(),
  circuitVersion: z.string(),
  verifierAddress: z.string().optional(),
  totpSecret: z.string(),
  otpauthUri: z.string(),
  chainId: z.number(),
});

const zkauthConfirmSchema = z.object({
  factorId: z.string().uuid(),
  token: z.string().length(6),
});

const zkauthRotateSchema = z.object({
  merkleRoot: z.string(),
  treeStorageUri: z.string(),
  treeJson: z.string().min(10),
  chainId: z.number(),
});

function isEnrollmentBusy(status: string): boolean {
  return (
    status === FactorStatus.Active ||
    status === FactorStatus.PendingChainConfirm ||
    status === FactorStatus.PendingRevoke
  );
}

export function registerFactorRoutes(router: Router): Router {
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
      const { uid, commitment, publicKey, circuitVersion, verifierAddress } =
        zkpassEnrollSchema.parse(req.body);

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

      if (config.isStrictBlockchainMode) {
        const { hasVerificationKey } = await import("../zkp/passwordless.js");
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
            },
          });

      if (chainClient.enabled) {
        try {
          await waitForChainWrite("commitmentRegistry.register", () =>
            chainClient.commitmentRegistry.register({ commitment, uidHash: uid })
          );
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
        status: chainClient.enabled ? "pending_chain_confirm" : "active",
      });
    })
  );

  router.post(
    "/factors/zkauth/enroll",
    authGuard,
    wrap(async (req, res) => {
      const {
        merkleRoot,
        treeStorageUri,
        treeJson,
        circuitVersion,
        verifierAddress,
        totpSecret,
        otpauthUri,
        chainId,
      } = zkauthEnrollSchema.parse(req.body);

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

      const encrypted = encryptSecret(totpSecret, config.appEncryptionKey);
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
              treeStorageUri,
              circuitVersion,
              verifierContract: verifierAddress,
              secretCiphertext: encrypted.ciphertext,
              secretIv: encrypted.iv,
              secretTag: encrypted.tag,
              keySalt: encrypted.salt,
            },
          })
        : await prisma.factor.create({
            data: {
              userId: req.user!.userId,
              type: FactorType.ZkTotp,
              status: initialStatus,
              label: `zkAuth-${chainId}`,
              merkleRoot,
              treeStorageUri,
              circuitVersion,
              verifierContract: verifierAddress,
              secretCiphertext: encrypted.ciphertext,
              secretIv: encrypted.iv,
              secretTag: encrypted.tag,
              keySalt: encrypted.salt,
            },
          });

      await prisma.merkleTreeCache.upsert({
        where: { factorId: factor.id },
        update: { root: merkleRoot, treeJson: treeJson ?? "{}", storageUri: treeStorageUri },
        create: {
          factorId: factor.id,
          root: merkleRoot,
          treeJson: treeJson ?? "{}",
          storageUri: treeStorageUri,
        },
      });

      if (chainClient.enabled) {
        try {
          await waitForChainWrite("merkleRootRegistry.setRoot", () =>
            chainClient.merkleRootRegistry.setRoot({ root: merkleRoot })
          );
          await prisma.factor.update({
            where: { id: factor.id },
            data: { status: FactorStatus.Pending },
          });
        } catch (err) {
          await prisma.factor.update({
            where: { id: factor.id },
            data: { status: FactorStatus.ChainFailed },
          });
          throw err;
        }
      }

      const qrCode = await toQrDataUrl(otpauthUri);

      res.status(201).json({
        factorId: factor.id,
        status: chainClient.enabled ? "pending_chain_confirm" : "pending",
        otpauthUri,
        qrCode,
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

      const cache = await prisma.merkleTreeCache.findUnique({
        where: { factorId: factor.id },
      });

      if (!cache || !cache.treeJson || cache.treeJson === "{}") {
        throw new AppError("FACTOR_001", 404, "zkAuth tree cache not found");
      }

      res.json({
        factorId: factor.id,
        merkleRoot: cache.root,
        treeJson: cache.treeJson,
        storageUri: cache.storageUri ?? null,
      });
    })
  );

  router.post(
    "/factors/zkauth/rotate",
    authGuard,
    wrap(async (req, res) => {
      const { merkleRoot, treeStorageUri, treeJson, chainId } = zkauthRotateSchema.parse(req.body);

      const factor = await prisma.factor.findFirst({
        where: {
          userId: req.user!.userId,
          type: FactorType.ZkTotp,
          status: FactorStatus.Active,
        },
      });

      if (!factor) {
        throw new AppError("FACTOR_001", 404, "Active zkAuth factor not found");
      }

      const existingCache = await prisma.merkleTreeCache.findUnique({
        where: { factorId: factor.id },
      });

      const nextStatus = chainClient.enabled
        ? FactorStatus.PendingChainConfirm
        : FactorStatus.Active;

      await prisma.factor.update({
        where: { id: factor.id },
        data: {
          status: nextStatus,
          label: `zkAuth-${chainId}`,
          merkleRoot,
          treeStorageUri,
        },
      });

      await prisma.merkleTreeCache.upsert({
        where: { factorId: factor.id },
        update: { root: merkleRoot, treeJson, storageUri: treeStorageUri },
        create: {
          factorId: factor.id,
          root: merkleRoot,
          treeJson,
          storageUri: treeStorageUri,
        },
      });

      if (chainClient.enabled) {
        try {
          await waitForChainWrite("merkleRootRegistry.setRoot", () =>
            chainClient.merkleRootRegistry.setRoot({ root: merkleRoot })
          );
          await prisma.factor.update({
            where: { id: factor.id },
            data: { status: FactorStatus.Active, confirmedAt: new Date() },
          });
        } catch (err) {
          await prisma.factor.update({
            where: { id: factor.id },
            data: {
              status: FactorStatus.Active,
              merkleRoot: factor.merkleRoot,
              treeStorageUri: factor.treeStorageUri,
            },
          });
          await prisma.merkleTreeCache.upsert({
            where: { factorId: factor.id },
            update: {
              root: factor.merkleRoot ?? merkleRoot,
              treeJson: existingCache?.treeJson ?? "{}",
              storageUri: factor.treeStorageUri,
            },
            create: {
              factorId: factor.id,
              root: factor.merkleRoot ?? merkleRoot,
              treeJson: existingCache?.treeJson ?? "{}",
              storageUri: factor.treeStorageUri,
            },
          });
          throw err;
        }
      }

      res.json({
        factorId: factor.id,
        merkleRoot,
        status: "active",
      });
    })
  );

  router.post(
    "/factors/zkauth/confirm",
    authGuard,
    wrap(async (req, res) => {
      const { factorId, token } = zkauthConfirmSchema.parse(req.body);

      const factor = await prisma.factor.findUnique({ where: { id: factorId } });
      if (!factor) throw new AppError("FACTOR_001", 404, "Factor not found");
      if (factor.userId !== req.user!.userId) {
        throw new AppError("FACTOR_003", 403, "Factor not owned by user");
      }
      if (factor.status !== FactorStatus.Pending) {
        throw new AppError("FACTOR_002", 400, "Factor already confirmed");
      }
      if (!factor.secretCiphertext) {
        throw new AppError("FACTOR_004", 400, "Factor has no stored secret");
      }

      const secret = decryptSecret(
        {
          ciphertext: factor.secretCiphertext,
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

  router.delete(
    "/factors/:id",
    authGuard,
    wrap(async (req, res) => {
      const id = req.params.id as string;

      const factor = await prisma.factor.findUnique({ where: { id } });
      if (!factor) throw new AppError("FACTOR_001", 404, "Factor not found");
      if (factor.userId !== req.user!.userId) {
        throw new AppError("FACTOR_003", 403, "Factor not owned by user");
      }

      if (chainClient.enabled && isBlockchainFactor(factor.type)) {
        const previousStatus = factor.status;
        await prisma.factor.update({
          where: { id },
          data: { status: FactorStatus.PendingRevoke },
        });

        try {
          if (factor.type === FactorType.ZkPasswordless && factor.commitment) {
            await waitForChainWrite("commitmentRegistry.revoke", () =>
              chainClient.commitmentRegistry.revoke(factor.commitment!)
            );
          } else if (factor.type === FactorType.ZkTotp && factor.merkleRoot) {
            await waitForChainWrite("merkleRootRegistry.revokeRoot", () =>
              chainClient.merkleRootRegistry.revokeRoot(factor.merkleRoot!)
            );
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
