import type { Request } from "express";
import { Prisma } from "@prisma/client";
import {
  AppError,
  FactorStatus,
  FactorType,
  ZK_TOTP_TIMESTEPS,
  type EncryptedFactorEnvelope,
  type ZkProofData,
} from "@blockchain-mfa/shared";
import { config } from "../config.js";
import { prisma } from "../db/prisma.js";
import { parseEncryptedFactorEnvelope } from "../factor-envelope.js";
import { randomId, randomToken, sha256Hex } from "../security.js";
import { getStore } from "../store.js";
import { normalizeZkAuthPublicSignals, verifyZkAuthGroth16Proof } from "../zkp/zkauth-proof.js";
import { chainClient } from "./chain/client.js";
import {
  confirmWalletScopedTransaction,
  isExpectedMerkleRootRegistration,
} from "./chain/wallet-registry.js";

const ROTATION_TTL_MS = 5 * 60_000;
const PREVIOUS_ROOT_GRACE_MS = 5 * 60_000;
const ROTATION_WARNING_STEPS = 30;

export type ZkAuthRotationFlow = "authenticated" | "login";

interface StoredRotationChallenge {
  id: string;
  flow: ZkAuthRotationFlow;
  userId: string;
  factorId: string;
  mfaChallengeId?: string;
  currentRoot: string;
  currentBaseStep: number;
  currentEpoch: number;
  nextBaseStep: number;
  nextEpoch: number;
  nonce: string;
  timestep: number;
  ipHash: string;
  userAgentHash: string;
}

interface RotationSubmission {
  factorId: string;
  rotationChallengeId: string;
  newRoot: string;
  newBaseStep: number;
  newEpoch: number;
  timestep: number;
  proof: ZkProofData;
  credentialEnvelope: EncryptedFactorEnvelope;
  chainTxHash?: string;
}

function rotationKey(id: string): string {
  return `zkauth:rotation:${id}`;
}

function requestContext(req: Pick<Request, "ip" | "get">) {
  return {
    ipHash: sha256Hex(req.ip ?? "unknown"),
    userAgentHash: sha256Hex(req.get("user-agent") ?? "unknown"),
  };
}

export function currentZkAuthTimestep(): number {
  return Math.floor(Date.now() / 30_000);
}

export function zkAuthExpiryStep(baseStep: number): number {
  return baseStep + ZK_TOTP_TIMESTEPS;
}

export function isZkAuthExpired(baseStep: number, timestep = currentZkAuthTimestep()): boolean {
  return timestep >= zkAuthExpiryStep(baseStep);
}

export function isZkAuthRotationDue(baseStep: number, timestep = currentZkAuthTimestep()): boolean {
  return timestep >= zkAuthExpiryStep(baseStep) - ROTATION_WARNING_STEPS;
}

export async function createZkAuthRotationChallenge(input: {
  userId: string;
  factorId: string;
  flow: ZkAuthRotationFlow;
  req: Pick<Request, "ip" | "get">;
  mfaChallengeId?: string;
}) {
  const factor = await prisma.factor.findFirst({
    where: {
      id: input.factorId,
      userId: input.userId,
      type: FactorType.ZkTotp,
      status: FactorStatus.Active,
    },
    include: { credentialEnvelope: true, walletBinding: true },
  });
  if (
    !factor || !factor.merkleRoot || factor.zkAuthBaseStep === null ||
    !factor.credentialEnvelope || !factor.walletBinding || factor.walletBinding.status !== "active"
  ) {
    throw new AppError("FACTOR_001", 404, "Rotatable zkAuth factor not found");
  }
  const payloadVersion = factor.zkAuthPayloadVersion ?? 1;
  if (payloadVersion !== 2) {
    throw new AppError("FACTOR_006", 409, "Legacy zkAuth factor requires one-time re-enrollment before rotation");
  }

  const timestep = currentZkAuthTimestep();
  if (input.flow === "authenticated" && !isZkAuthRotationDue(factor.zkAuthBaseStep, timestep)) {
    throw new AppError("FACTOR_006", 409, "zkAuth rotation is not due yet");
  }

  const currentEpoch = factor.zkAuthEpoch ?? 0;
  // Include the previous step so an authenticator one window behind can still confirm the new tree.
  const nextBaseStep = Math.max(0, timestep - 1);
  const challenge: StoredRotationChallenge = {
    id: randomId(),
    flow: input.flow,
    userId: input.userId,
    factorId: factor.id,
    ...(input.mfaChallengeId ? { mfaChallengeId: input.mfaChallengeId } : {}),
    currentRoot: factor.merkleRoot,
    currentBaseStep: factor.zkAuthBaseStep,
    currentEpoch,
    nextBaseStep,
    nextEpoch: currentEpoch + 1,
    nonce: BigInt(`0x${randomToken(16)}`).toString(),
    timestep,
    ...requestContext(input.req),
  };
  await getStore().set(rotationKey(challenge.id), JSON.stringify(challenge), ROTATION_TTL_MS);

  return {
    mode: "rotate" as const,
    rotationChallengeId: challenge.id,
    nonce: challenge.nonce,
    timestep: challenge.timestep,
    currentRoot: challenge.currentRoot,
    currentBaseStep: challenge.currentBaseStep,
    currentEpoch: challenge.currentEpoch,
    nextBaseStep: challenge.nextBaseStep,
    nextEpoch: challenge.nextEpoch,
    payloadVersion,
    credentialEnvelope: {
      ciphertext: factor.credentialEnvelope.ciphertext,
      scheme: factor.credentialEnvelope.scheme as EncryptedFactorEnvelope["scheme"],
      version: factor.credentialEnvelope.version as 1,
    },
    enrollmentMetadata: {
      chainId: config.chainId,
      requiresClientTransactions: config.isStrictBlockchainMode,
      ...(config.isStrictBlockchainMode
        ? { merkleRootRegistryAddress: chainClient.registryAddresses.merkleRoot ?? undefined }
        : {}),
    },
    expiresAt: new Date(Date.now() + ROTATION_TTL_MS).toISOString(),
  };
}

async function consumeRotationChallenge(
  id: string,
  req: Pick<Request, "ip" | "get">
): Promise<StoredRotationChallenge> {
  const raw = await getStore().take(rotationKey(id));
  if (!raw) throw new AppError("AUTH_007", 410, "zkAuth rotation challenge expired or consumed");
  const challenge = JSON.parse(raw) as StoredRotationChallenge;
  const context = requestContext(req);
  if (challenge.id !== id || challenge.ipHash !== context.ipHash || challenge.userAgentHash !== context.userAgentHash) {
    throw new AppError("AUTH_004", 403, "zkAuth rotation context mismatch");
  }
  return challenge;
}

export async function applyZkAuthRotation(input: {
  userId: string;
  flow: ZkAuthRotationFlow;
  mfaChallengeId?: string;
  submission: RotationSubmission;
  req: Pick<Request, "ip" | "get">;
}) {
  const challenge = await consumeRotationChallenge(input.submission.rotationChallengeId, input.req);
  if (
    challenge.flow !== input.flow || challenge.userId !== input.userId ||
    challenge.factorId !== input.submission.factorId ||
    challenge.mfaChallengeId !== input.mfaChallengeId
  ) {
    throw new AppError("AUTH_004", 403, "zkAuth rotation challenge mismatch");
  }
  if (
    input.submission.newBaseStep !== challenge.nextBaseStep ||
    input.submission.newEpoch !== challenge.nextEpoch ||
    input.submission.newRoot === challenge.currentRoot
  ) {
    throw new AppError("FACTOR_006", 409, "Invalid zkAuth epoch transition");
  }
  if (![challenge.timestep - 1, challenge.timestep, challenge.timestep + 1].includes(input.submission.timestep)) {
    throw new AppError("FACTOR_005", 401, "zkAuth rotation proof timestep is outside the challenge window");
  }

  const signals = normalizeZkAuthPublicSignals(input.submission.proof.pub_signals);
  if (
    !signals || signals.root !== input.submission.newRoot ||
    signals.nonce !== challenge.nonce || Number(signals.timestep) !== input.submission.timestep
  ) {
    throw new AppError("FACTOR_005", 401, "zkAuth rotation proof challenge mismatch");
  }
  if (!await verifyZkAuthGroth16Proof(
    input.submission.proof,
    input.submission.newRoot,
    input.submission.timestep,
    challenge.nonce
  )) {
    throw new AppError("FACTOR_005", 401, "Invalid zkAuth rotation proof");
  }

  const storedEnvelope = parseEncryptedFactorEnvelope(input.submission.credentialEnvelope.ciphertext);
  if (
    storedEnvelope.scheme !== input.submission.credentialEnvelope.scheme ||
    storedEnvelope.version !== input.submission.credentialEnvelope.version
  ) {
    throw new AppError("AUTH_004", 422, "Encrypted factor envelope metadata mismatch");
  }

  const factor = await prisma.factor.findFirst({
    where: { id: challenge.factorId, userId: challenge.userId },
    include: { walletBinding: true },
  });
  if (
    !factor || factor.status !== FactorStatus.Active || !factor.walletBinding ||
    factor.walletBinding.status !== "active" || factor.walletBinding.chainId !== config.chainId ||
    factor.merkleRoot !== challenge.currentRoot || factor.zkAuthBaseStep !== challenge.currentBaseStep ||
    (factor.zkAuthEpoch ?? 0) !== challenge.currentEpoch || (factor.zkAuthPayloadVersion ?? 1) !== 2
  ) {
    throw new AppError("FACTOR_003", 409, "zkAuth factor changed during rotation");
  }

  if (chainClient.enabled) {
    await confirmWalletScopedTransaction({
      action: "Merkle root rotation",
      transactionHash: input.submission.chainTxHash,
      walletAddress: factor.walletBinding.address,
      registryAddress: chainClient.registryAddresses.merkleRoot,
      isActive: async () =>
        await chainClient.merkleRootRegistry.verifyActiveRoot(
          input.submission.newRoot,
          factor.walletBinding!.address
        ) === true,
      hasExpectedCall: (transactionInput) =>
        isExpectedMerkleRootRegistration(transactionInput, input.submission.newRoot),
    });
  }

  const previousRootValidUntil = new Date(Date.now() + PREVIOUS_ROOT_GRACE_MS);
  await prisma.$transaction(async (tx) => {
    const updated = await tx.factor.updateMany({
      where: {
        id: factor.id,
        userId: input.userId,
        status: FactorStatus.Active,
        merkleRoot: challenge.currentRoot,
        zkAuthBaseStep: challenge.currentBaseStep,
        zkAuthEpoch: factor.zkAuthEpoch,
        zkAuthPayloadVersion: 2,
      },
      data: {
        zkAuthPreviousRoot: challenge.currentRoot,
        zkAuthPreviousBaseStep: challenge.currentBaseStep,
        zkAuthPreviousEpoch: challenge.currentEpoch,
        zkAuthPreviousValidUntil: previousRootValidUntil,
        merkleRoot: input.submission.newRoot,
        zkAuthBaseStep: input.submission.newBaseStep,
        zkAuthEpoch: input.submission.newEpoch,
        zkAuthPayloadVersion: 2,
        zkAuthRotationTxHash: input.submission.chainTxHash ?? null,
        lastUsedStep: input.submission.timestep,
      },
    });
    if (updated.count !== 1) throw new AppError("FACTOR_003", 409, "Concurrent zkAuth rotation detected");
    await tx.factorCredentialEnvelope.upsert({
      where: { factorId: factor.id },
      update: storedEnvelope,
      create: { factorId: factor.id, ...storedEnvelope },
    });
  }, { isolationLevel: Prisma.TransactionIsolationLevel.Serializable });

  return {
    status: "rotated" as const,
    factorId: factor.id,
    merkleRoot: input.submission.newRoot,
    baseStep: input.submission.newBaseStep,
    epoch: input.submission.newEpoch,
    previousRootValidUntil: previousRootValidUntil.toISOString(),
  };
}
