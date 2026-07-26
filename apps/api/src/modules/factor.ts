import { Router } from "express";
import { z } from "zod";
import { decodeFunctionData } from "viem";
import { prisma } from "../db/prisma.js";
import { authGuard } from "../middleware/auth.js";
import { wrap } from "../middleware/async.js";
import { chainClient } from "./chain/client.js";
import {
  createRecoveryCodes,
  createRecoveryCodeHash,
  randomId,
  randomToken,
  sha256Hex,
} from "../security.js";
import { config } from "../config.js";
import { getStore } from "../store.js";
import { verifyWalletProof, walletProofStoreKey } from "../wallet-tokens.js";
import { generateNonce, verifyZKPassProof } from "../zkp/passwordless.js";
import { verifyZkAuthGroth16Proof } from "../zkp/zkauth-proof.js";
import { AppError, FactorType, FactorStatus, ZK_TOTP_TIMESTEPS } from "@blockchain-mfa/shared";
import { parseEncryptedFactorEnvelope } from "../factor-envelope.js";
import {
  confirmWalletScopedTransaction,
  isExpectedMerkleRootRegistration,
  isExpectedMerkleRootRevocation,
} from "./chain/wallet-registry.js";
import {
  applyZkAuthRotation,
  createZkAuthRotationChallenge,
} from "./zkauth-rotation.js";

const ZKPASS_REAL_CIRCUIT_VERSION = "v1.0.0";
const ZKAUTH_CONFIRMATION_TTL_MS = 5 * 60 * 1000;
const ZKPASS_ENROLLMENT_TTL_MS = 5 * 60 * 1000;
const TX_HASH_PATTERN = /^0x[0-9a-fA-F]{64}$/;
const commitmentEnrollmentAbi = [{
  type: "function",
  name: "register",
  inputs: [
    { name: "commitment", type: "bytes32" },
    { name: "uidHash", type: "bytes32" },
  ],
  outputs: [],
  stateMutability: "nonpayable",
}] as const;
function isBlockchainFactor(type: string): boolean {
  return type === FactorType.ZkPasswordless || type === FactorType.ZkTotp;
}

function isCurrentWalletBoundZkFactor(factor: any): boolean {
  const binding = factor.walletBinding;
  return (
    factor.status === FactorStatus.Active &&
    isBlockchainFactor(factor.type) &&
    Boolean(factor.walletBindingId) &&
    binding?.status === "active" &&
    binding.userId === factor.userId &&
    binding.chainId === config.chainId
  );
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

function bytes32(value: string): `0x${string}` {
  const normalized = value.trim();
  if (/^0x[0-9a-fA-F]{64}$/.test(normalized)) return normalized.toLowerCase() as `0x${string}`;
  if (/^[0-9]+$/.test(normalized)) {
    return `0x${BigInt(normalized).toString(16).padStart(64, "0")}` as `0x${string}`;
  }
  if (/^[0-9a-fA-F]{1,64}$/.test(normalized)) {
    return `0x${normalized.toLowerCase().padStart(64, "0")}` as `0x${string}`;
  }
  throw new AppError("ZK_002", 400, "Invalid bytes32 enrollment value");
}

function isExpectedCommitmentRegistration(input: string | undefined, commitment: string, uid: string): boolean {
  if (!input) return false;
  try {
    const decoded = decodeFunctionData({ abi: commitmentEnrollmentAbi, data: input as `0x${string}` });
    return (
      decoded.functionName === "register" &&
      decoded.args?.[0]?.toLowerCase() === bytes32(commitment).toLowerCase() &&
      decoded.args?.[1]?.toLowerCase() === `0x${sha256Hex(uid.trim().toLowerCase())}`
    );
  } catch {
    return false;
  }
}

function currentTimestep(): number {
  return Math.floor(Date.now() / 30000);
}

function zkauthConfirmationKey(factorId: string): string {
  return `zkauth:enroll:${factorId}`;
}

function zkpassEnrollmentKey(enrollmentId: string): string {
  return `zkpass:enrollment:${enrollmentId}`;
}

function canonicalizeUid(uid: string): string {
  return uid.trim().toLowerCase();
}

function validateZkAuthBaseStep(baseStep: number): void {
  const now = currentTimestep();
  if (baseStep > now + 1 || baseStep + ZK_TOTP_TIMESTEPS <= now - 1) {
    throw new AppError("FACTOR_006", 400, "Invalid zkAuth baseStep");
  }
}

const proofSchema = z.object({
  pi_a: z.tuple([z.string(), z.string()]),
  pi_b: z.tuple([z.tuple([z.string(), z.string()]), z.tuple([z.string(), z.string()])]),
  pi_c: z.tuple([z.string(), z.string()]),
  pub_signals: z.array(z.string()),
});

const zkpassEnrollmentChallengeSchema = z.object({}).strict();

const encryptedEnvelopeSchema = z.object({
  ciphertext: z.string().min(1),
  scheme: z.literal("x25519-xsalsa20-poly1305"),
  version: z.literal(1),
}).strict();

const zkpassEnrollSchema = z.object({
  uid: z.string().min(3).max(100),
  commitment: z.string(),
  publicKey: z.string().optional(),
  circuitVersion: z.string(),
  verifierAddress: z.string().optional(),
  walletProofToken: z.string().min(1).max(4096),
  enrollmentId: z.string().regex(/^[a-f0-9]{32,128}$/i),
  proof: proofSchema,
  credentialEnvelope: encryptedEnvelopeSchema,
  chainTxHash: z.string().regex(TX_HASH_PATTERN).optional(),
}).strict();

const zkauthEnrollSchema = z.object({
  merkleRoot: z.string(),
  baseStep: z.number().int(),
  payloadVersion: z.literal(2),
  circuitVersion: z.string(),
  verifierAddress: z.string().optional(),
  walletProofToken: z.string().min(1).max(4096),
  credentialEnvelope: encryptedEnvelopeSchema,
  chainTxHash: z.string().regex(TX_HASH_PATTERN).optional(),
}).strict();

const zkauthConfirmSchema = z.object({
  factorId: z.string().uuid(),
  timestep: z.number().int(),
  proof: proofSchema,
}).strict();

const zkauthRotationPrepareSchema = z.object({
  factorId: z.string().uuid(),
  walletProofToken: z.string().min(1).max(4096),
}).strict();

const zkauthRotationSubmitSchema = z.object({
  factorId: z.string().uuid(),
  rotationChallengeId: z.string().uuid(),
  newRoot: z.string(),
  newBaseStep: z.number().int().nonnegative(),
  newEpoch: z.number().int().nonnegative(),
  timestep: z.number().int().nonnegative(),
  proof: proofSchema,
  continuityProof: proofSchema,
  credentialEnvelope: encryptedEnvelopeSchema,
  chainTxHash: z.string().regex(TX_HASH_PATTERN).optional(),
}).strict();

const zkauthRotationCleanupSchema = z.object({
  factorId: z.string().uuid(),
  walletProofToken: z.string().min(1).max(4096),
  chainTxHash: z.string().regex(TX_HASH_PATTERN).optional(),
}).strict();

function isEnrollmentBusy(status: string): boolean {
  return (
    status === FactorStatus.Active ||
    status === FactorStatus.PendingChainConfirm ||
    status === FactorStatus.PendingRevoke ||
    status === "upgrade_required"
  );
}

async function requireWalletProofForFactor(
  userId: string,
  walletProofToken: string,
  purpose: "enroll" | "revoke" | "rotate",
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
    if (existing.chainId !== config.chainId) {
      throw new AppError("AUTH_004", 409, "Wallet binding is not active on the configured chain");
    }
    return existing;
  }

  if (purpose !== "enroll") {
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

/**
 * Recovery codes are the only way back for a user who loses the bound wallet,
 * so every ZK factor type issues them at enrollment. Replaces any unused codes
 * so a re-enrollment does not leave stale ones redeemable.
 */
async function issueRecoveryCodes(userId: string, factorId: string): Promise<string[]> {
  const recoveryCodes = createRecoveryCodes();
  const data = await Promise.all(
    recoveryCodes.map(async (code) => ({
      userId,
      factorId,
      codeHash: await createRecoveryCodeHash(code),
    }))
  );
  await prisma.recoveryCode.createMany({ data });
  return recoveryCodes;
}

async function revokeFactorAndDeleteEnvelope(factorId: string): Promise<void> {
  await prisma.$transaction(async (tx) => {
    await tx.factor.update({
      where: { id: factorId },
      data: {
        status: FactorStatus.Revoked,
        revokedAt: new Date(),
      },
    });
    await tx.factorCredentialEnvelope.deleteMany({ where: { factorId } });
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

  router.post(
    "/factors/zkpass/enrollment/challenge",
    authGuard,
    wrap(async (req, res) => {
      zkpassEnrollmentChallengeSchema.parse(req.body);
      const enrollmentId = randomToken(32);
      const uid = randomId();
      const nonce = generateNonce();
      const expiresAt = new Date(Date.now() + ZKPASS_ENROLLMENT_TTL_MS);
      await getStore().set(
        zkpassEnrollmentKey(enrollmentId),
        JSON.stringify({
          userId: req.user!.userId,
          uid,
          nonce,
        }),
        ZKPASS_ENROLLMENT_TTL_MS
      );

      res.json({ enrollmentId, uid, nonce, expiresAt: expiresAt.toISOString() });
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
              "upgrade_required",
            ],
          },
        },
        include: { walletBinding: true },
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
          ...(f.type === FactorType.ZkTotp && f.zkAuthBaseStep !== null
            ? {
                zkAuthEpoch: f.zkAuthEpoch ?? 0,
                zkAuthBaseStep: f.zkAuthBaseStep,
                zkAuthExpiresAt: new Date((f.zkAuthBaseStep + ZK_TOTP_TIMESTEPS) * 30_000).toISOString(),
                zkAuthPayloadVersion: f.zkAuthPayloadVersion ?? 1,
                zkAuthPreviousRootPendingCleanup: Boolean(f.zkAuthPreviousRoot),
                ...(f.zkAuthPreviousRoot
                  ? {
                      zkAuthPreviousRoot: f.zkAuthPreviousRoot,
                      zkAuthPreviousValidUntil: f.zkAuthPreviousValidUntil?.toISOString(),
                    }
                  : {}),
              }
            : {}),
        })),
        mfaRequired: factors.some(isCurrentWalletBoundZkFactor),
      });
    })
  );

  router.post(
    "/factors/zkpass/enroll",
    authGuard,
    wrap(async (req, res) => {
      const { uid, commitment, publicKey, circuitVersion, verifierAddress, walletProofToken, enrollmentId, proof, credentialEnvelope, chainTxHash } =
        zkpassEnrollSchema.parse(req.body);
      const storedEnvelope = parseEncryptedFactorEnvelope(credentialEnvelope.ciphertext);
      if (storedEnvelope.scheme !== credentialEnvelope.scheme || storedEnvelope.version !== credentialEnvelope.version) {
        throw new AppError("AUTH_004", 422, "Encrypted factor envelope metadata mismatch");
      }
      const enrollmentData = await getStore().take(zkpassEnrollmentKey(enrollmentId));
      if (!enrollmentData) {
        throw new AppError("AUTH_007", 410, "ZKPass enrollment challenge expired or was already used");
      }
      const enrollment = JSON.parse(enrollmentData) as { userId: string; uid: string; nonce: string };
      const canonicalUid = canonicalizeUid(uid);
      if (enrollment.userId !== req.user!.userId || enrollment.uid !== canonicalUid) {
        throw new AppError("AUTH_004", 403, "ZKPass enrollment challenge mismatch");
      }
      if (!await verifyZKPassProof(proof, canonicalUid, enrollment.nonce, commitment)) {
        throw new AppError("ZK_002", 401, "ZKPass enrollment proof verification failed");
      }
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
          "Active ZKPass factor already exists — revoke it first"
        );
      }

      const factorId = existing?.id;
      const initialStatus = chainClient.enabled
        ? FactorStatus.PendingChainConfirm
        : FactorStatus.Active;

      const factor = await prisma.$transaction(async (tx) => {
        const saved = existing
        ? await tx.factor.update({
            where: { id: existing.id },
            data: {
              status: initialStatus,
              confirmedAt: chainClient.enabled ? null : new Date(),
              revokedAt: null,
              label: "ZKPass",
              zkPassUid: canonicalUid,
              commitment,
              publicKey: publicKey ?? null,
              circuitVersion,
              verifierContract: verifierAddress,
              walletBindingId: binding.id,
              chainTxHash: chainTxHash ?? null,
            },
          })
        : await tx.factor.create({
            data: {
              userId: req.user!.userId,
              type: FactorType.ZkPasswordless,
              status: initialStatus,
              confirmedAt: chainClient.enabled ? null : new Date(),
              label: "ZKPass",
              zkPassUid: canonicalUid,
              commitment,
              publicKey,
              circuitVersion,
              verifierContract: verifierAddress,
              walletBindingId: binding.id,
              chainTxHash: chainTxHash ?? null,
            },
          });
        await tx.factorCredentialEnvelope.upsert({
          where: { factorId: saved.id },
          update: storedEnvelope,
          create: { factorId: saved.id, ...storedEnvelope },
        });
        return saved;
      });

      if (chainClient.enabled) {
        try {
          const isRegistered = async () =>
            await chainClient.commitmentRegistry.verify(commitment, binding.address) === true;
          await confirmWalletScopedTransaction({
            action: "Commitment registry enrollment",
            transactionHash: chainTxHash,
            walletAddress: binding.address,
            registryAddress: chainClient.registryAddresses.commitment,
            isActive: isRegistered,
            hasExpectedCall: (transactionInput) =>
              isExpectedCommitmentRegistration(transactionInput, commitment, uid),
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

      // ZKPass enrollment used to issue none, so a ZKPass-only user had no exit
      // at all if they lost the bound wallet.
      const recoveryCodes = await issueRecoveryCodes(req.user!.userId, factor.id);

      res.status(201).json({
        factorId: factorId ?? factor.id,
        status: "active",
        recoveryCodes,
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
        payloadVersion,
        circuitVersion,
        verifierAddress,
        walletProofToken,
        credentialEnvelope,
        chainTxHash,
      } = zkauthEnrollSchema.parse(req.body);
      const storedEnvelope = parseEncryptedFactorEnvelope(credentialEnvelope.ciphertext);
      if (storedEnvelope.scheme !== credentialEnvelope.scheme || storedEnvelope.version !== credentialEnvelope.version) {
        throw new AppError("AUTH_004", 422, "Encrypted factor envelope metadata mismatch");
      }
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
          "Active zkAuth factor already exists — revoke it first"
        );
      }

      const initialStatus = chainClient.enabled
        ? FactorStatus.PendingChainConfirm
        : FactorStatus.Pending;

      const factor = await prisma.$transaction(async (tx) => {
        const saved = existing
        ? await tx.factor.update({
            where: { id: existing.id },
            data: {
              status: initialStatus,
              confirmedAt: null,
              revokedAt: null,
              label: `zkAuth-${chainId}`,
              merkleRoot,
              zkAuthBaseStep: baseStep,
              zkAuthEpoch: 0,
              zkAuthPayloadVersion: payloadVersion,
              zkAuthPreviousRoot: null,
              zkAuthPreviousBaseStep: null,
              zkAuthPreviousEpoch: null,
              zkAuthPreviousValidUntil: null,
              zkAuthRotationTxHash: null,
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
        : await tx.factor.create({
            data: {
              userId: req.user!.userId,
              type: FactorType.ZkTotp,
              status: initialStatus,
              confirmedAt: null,
              label: `zkAuth-${chainId}`,
              merkleRoot,
              zkAuthBaseStep: baseStep,
              zkAuthEpoch: 0,
              zkAuthPayloadVersion: payloadVersion,
              zkAuthPreviousRoot: null,
              zkAuthPreviousBaseStep: null,
              zkAuthPreviousEpoch: null,
              zkAuthPreviousValidUntil: null,
              zkAuthRotationTxHash: null,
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
        await tx.factorCredentialEnvelope.upsert({
          where: { factorId: saved.id },
          update: storedEnvelope,
          create: { factorId: saved.id, ...storedEnvelope },
        });
        return saved;
      });

      if (chainClient.enabled) {
        try {
          const isRegistered = async () =>
            await chainClient.merkleRootRegistry.verifyActiveRoot(merkleRoot, binding.address) === true;
          await confirmWalletScopedTransaction({
            action: "Merkle root enrollment",
            transactionHash: chainTxHash,
            walletAddress: binding.address,
            registryAddress: chainClient.registryAddresses.merkleRoot,
            isActive: isRegistered,
            hasExpectedCall: (transactionInput) =>
              isExpectedMerkleRootRegistration(transactionInput, merkleRoot),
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
          epoch: 0,
          payloadVersion,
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
    "/factors/zkauth/rotation/prepare",
    authGuard,
    wrap(async (req, res) => {
      const { factorId, walletProofToken } = zkauthRotationPrepareSchema.parse(req.body);
      await requireWalletProofForFactor(
        req.user!.userId,
        walletProofToken,
        "rotate",
        req
      );
      const challenge = await createZkAuthRotationChallenge({
        userId: req.user!.userId,
        factorId,
        flow: "authenticated",
        req,
      });
      res.json(challenge);
    })
  );

  router.post(
    "/factors/zkauth/rotation/submit",
    authGuard,
    wrap(async (req, res) => {
      const submission = zkauthRotationSubmitSchema.parse(req.body);
      const result = await applyZkAuthRotation({
        userId: req.user!.userId,
        flow: "authenticated",
        submission,
        req,
      });
      res.json(result);
    })
  );

  router.post(
    "/factors/zkauth/rotation/cleanup",
    authGuard,
    wrap(async (req, res) => {
      const { factorId, walletProofToken, chainTxHash } = zkauthRotationCleanupSchema.parse(req.body);
      const binding = await requireWalletProofForFactor(
        req.user!.userId,
        walletProofToken,
        "rotate",
        req
      );
      const factor = await prisma.factor.findUnique({ where: { id: factorId } });
      if (
        !factor || factor.userId !== req.user!.userId || factor.type !== FactorType.ZkTotp ||
        factor.status !== FactorStatus.Active || factor.walletBindingId !== binding.id ||
        !factor.zkAuthPreviousRoot || !factor.zkAuthPreviousValidUntil
      ) {
        throw new AppError("FACTOR_001", 404, "Previous zkAuth root cleanup not found");
      }
      if (factor.zkAuthPreviousValidUntil > new Date()) {
        throw new AppError("FACTOR_006", 409, "Previous zkAuth root is still inside the grace period");
      }

      const previousRoot = factor.zkAuthPreviousRoot;
      if (chainClient.enabled) {
        await confirmWalletScopedTransaction({
          action: "Previous Merkle root cleanup",
          transactionHash: chainTxHash,
          walletAddress: binding.address,
          registryAddress: chainClient.registryAddresses.merkleRoot,
          isActive: async () =>
            await chainClient.merkleRootRegistry.verifyActiveRoot(previousRoot, binding.address) === false,
          hasExpectedCall: (transactionInput) =>
            isExpectedMerkleRootRevocation(transactionInput, binding.address, previousRoot),
        });
      }

      const cleared = await prisma.factor.updateMany({
        where: {
          id: factor.id,
          userId: req.user!.userId,
          zkAuthPreviousRoot: previousRoot,
          zkAuthPreviousValidUntil: { lte: new Date() },
        },
        data: {
          zkAuthPreviousRoot: null,
          zkAuthPreviousBaseStep: null,
          zkAuthPreviousEpoch: null,
          zkAuthPreviousValidUntil: null,
        },
      });
      if (cleared.count !== 1) {
        throw new AppError("FACTOR_003", 409, "Previous zkAuth root cleanup changed concurrently");
      }
      res.json({ status: "previous_root_cleaned", factorId: factor.id });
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

      const recoveryCodes = await issueRecoveryCodes(req.user!.userId, factorId);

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

          await revokeFactorAndDeleteEnvelope(id);
        } catch (err) {
          await prisma.factor.update({
            where: { id },
            data: { status: previousStatus },
          });
          throw err;
        }
      } else {
        await revokeFactorAndDeleteEnvelope(id);
      }

      res.json({ message: "factor_revoked" });
    })
  );

  return router;
}
