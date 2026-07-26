import type { Request } from "express";
import { Prisma } from "@prisma/client";
import {
  AppError,
  AuthEventOutcome,
  FactorStatus,
  FactorType,
  ZK_TOTP_TIMESTEPS,
  type EncryptedFactorEnvelope,
  type ZkAuthLeafProofMode,
  type ZkProofData,
} from "@blockchain-mfa/shared";
import { config } from "../config.js";
import { prisma } from "../db/prisma.js";
import { parseEncryptedFactorEnvelope } from "../factor-envelope.js";
import { randomId, randomToken, sha256Hex } from "../security.js";
import { getStore } from "../store.js";
import { normalizeZkAuthPublicSignals, verifyZkAuthGroth16Proof } from "../zkp/zkauth-proof.js";
import { createAuthEvent } from "./audit-anchor.js";
import { chainClient } from "./chain/client.js";
import {
  confirmWalletScopedTransaction,
  isExpectedMerkleRootRegistration,
} from "./chain/wallet-registry.js";

const ROTATION_TTL_MS = 5 * 60_000;
const PREVIOUS_ROOT_GRACE_MS = 5 * 60_000;
const ROTATION_WARNING_STEPS = 30;
const ROTATION_DENIAL_LIMIT = 5;
const ROTATION_DENIAL_TTL_MS = 15 * 60_000;

export type ZkAuthRotationFlow = "authenticated" | "login";

/** The request fields every rotation step needs: client identity plus the id audit events are keyed on. */
type RotationRequest = Pick<Request, "ip" | "get" | "requestId">;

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
  continuityStep: number;
  continuityMode: ZkAuthLeafProofMode;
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
  continuityProof: ZkProofData;
  credentialEnvelope: EncryptedFactorEnvelope;
  chainTxHash?: string;
}

function rotationKey(id: string): string {
  return `zkauth:rotation:${id}`;
}

function rotationDenialKey(factorId: string): string {
  return `zkauth:rotation:denied:${factorId}`;
}

/**
 * Rotation is the one flow where a caller gets to name a root, so repeated
 * failures are worth rate limiting per factor rather than per IP: an attacker
 * probing the continuity gate would otherwise get unlimited attempts by simply
 * re-requesting challenges.
 */
async function assertRotationNotThrottled(factorId: string): Promise<void> {
  const denials = Number((await getStore().get(rotationDenialKey(factorId))) ?? "0");
  if (denials >= ROTATION_DENIAL_LIMIT) {
    throw new AppError("RATE_001", 429, "Too many failed zkAuth rotation attempts");
  }
}

async function recordRotationDenial(
  challenge: StoredRotationChallenge,
  code: string,
  req: RotationRequest
): Promise<void> {
  try {
    const store = getStore();
    const key = rotationDenialKey(challenge.factorId);
    const denials = await store.incr(key);
    if (denials === 1) await store.expire(key, ROTATION_DENIAL_TTL_MS);
    // Only server-known values are recorded. Never the submitted proof signals,
    // the envelope ciphertext, or the caller-supplied root.
    await createAuthEvent(
      challenge.userId,
      "zkauth.rotation.denied",
      AuthEventOutcome.Failure,
      code,
      req.requestId,
      req.ip ?? "unknown",
      req.get("user-agent") ?? "unknown",
      { merkleRoot: challenge.currentRoot }
    );
  } catch (err) {
    console.warn("[zkauth] rotation denial bookkeeping failed:", err);
  }
}

async function recordRotationSuccess(
  challenge: StoredRotationChallenge,
  merkleRoot: string,
  req: RotationRequest
): Promise<void> {
  try {
    await getStore().del(rotationDenialKey(challenge.factorId));
    await createAuthEvent(
      challenge.userId,
      "zkauth.rotation.applied",
      AuthEventOutcome.Success,
      undefined,
      req.requestId,
      req.ip ?? "unknown",
      req.get("user-agent") ?? "unknown",
      { merkleRoot }
    );
  } catch (err) {
    console.warn("[zkauth] rotation success bookkeeping failed:", err);
  }
}

function requestContext(req: RotationRequest) {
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

/**
 * Choose the leaf of the enrolled epoch that the continuity proof must open.
 * While the epoch is live the user's current code is itself a leaf. Once it has
 * expired no current code is in the tree any more, so the server names a random
 * leaf instead: only a client holding the decrypted epoch can open it, which is
 * exactly the possession the rotation flow otherwise fails to demand.
 */
function pickContinuityStep(
  baseStep: number,
  timestep: number
): { step: number; mode: ZkAuthLeafProofMode } {
  if (timestep >= baseStep && timestep < baseStep + ZK_TOTP_TIMESTEPS) {
    return { step: timestep, mode: "live" };
  }
  const index = Number(BigInt(`0x${randomToken(8)}`) % BigInt(ZK_TOTP_TIMESTEPS));
  return { step: baseStep + index, mode: "sampled" };
}

export async function createZkAuthRotationChallenge(input: {
  userId: string;
  factorId: string;
  flow: ZkAuthRotationFlow;
  req: RotationRequest;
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
  await assertRotationNotThrottled(factor.id);

  const timestep = currentZkAuthTimestep();
  if (input.flow === "authenticated" && !isZkAuthRotationDue(factor.zkAuthBaseStep, timestep)) {
    throw new AppError("FACTOR_006", 409, "zkAuth rotation is not due yet");
  }

  const currentEpoch = factor.zkAuthEpoch ?? 0;
  // Include the previous step so an authenticator one window behind can still confirm the new tree.
  const nextBaseStep = Math.max(0, timestep - 1);
  const continuity = pickContinuityStep(factor.zkAuthBaseStep, timestep);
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
    continuityStep: continuity.step,
    continuityMode: continuity.mode,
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
    continuityStep: challenge.continuityStep,
    continuityMode: challenge.continuityMode,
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
  req: RotationRequest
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

interface RotationInput {
  userId: string;
  flow: ZkAuthRotationFlow;
  mfaChallengeId?: string;
  submission: RotationSubmission;
  req: RotationRequest;
}

export async function applyZkAuthRotation(input: RotationInput) {
  const challenge = await consumeRotationChallenge(input.submission.rotationChallengeId, input.req);
  try {
    const result = await applyRotationForChallenge(challenge, input);
    await recordRotationSuccess(challenge, result.merkleRoot, input.req);
    return result;
  } catch (err) {
    if (err instanceof AppError) await recordRotationDenial(challenge, err.code, input.req);
    throw err;
  }
}

async function applyRotationForChallenge(challenge: StoredRotationChallenge, input: RotationInput) {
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

  // Continuity gate. The epoch proof below is taken against a root the caller
  // chose, so on its own it proves nothing about the enrolled factor. This proof
  // is taken against the root the server already trusts, at a step the server
  // named, under this challenge's single-use nonce — it can only be produced by
  // a client that decrypted the enrolled epoch. It runs before the epoch proof
  // and before any RPC call, so a forged submission never reaches the chain and
  // never touches Factor.merkleRoot.
  const continuitySignals = normalizeZkAuthPublicSignals(input.submission.continuityProof.pub_signals);
  const continuityStep = continuitySignals ? Number(continuitySignals.timestep) : Number.NaN;
  const acceptedContinuitySteps = challenge.continuityMode === "live"
    ? [challenge.continuityStep - 1, challenge.continuityStep, challenge.continuityStep + 1]
    : [challenge.continuityStep];
  if (
    !continuitySignals ||
    continuitySignals.root !== challenge.currentRoot ||
    continuitySignals.nonce !== challenge.nonce ||
    !Number.isSafeInteger(continuityStep) ||
    !acceptedContinuitySteps.includes(continuityStep) ||
    continuityStep < challenge.currentBaseStep ||
    continuityStep >= challenge.currentBaseStep + ZK_TOTP_TIMESTEPS
  ) {
    throw new AppError("FACTOR_009", 401, "zkAuth continuity proof does not match the rotation challenge");
  }
  if (!await verifyZkAuthGroth16Proof(
    input.submission.continuityProof,
    challenge.currentRoot,
    continuityStep,
    challenge.nonce
  )) {
    throw new AppError("FACTOR_009", 401, "zkAuth rotation is not authorized by the enrolled epoch");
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
  // Rotating back onto the root still inside its grace window would resurrect an
  // epoch the user is in the middle of retiring.
  if (factor.zkAuthPreviousRoot === input.submission.newRoot) {
    throw new AppError("FACTOR_006", 409, "Invalid zkAuth epoch transition");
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
