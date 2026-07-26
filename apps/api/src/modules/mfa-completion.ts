import type { Response } from "express";
import {
  AppError,
  AuthEventOutcome,
  ChallengeStatus,
  FactorStatus,
  FactorType,
  MAX_MFA_ATTEMPTS,
  type PublicUser,
} from "@blockchain-mfa/shared";
import { config } from "../config.js";
import { prisma } from "../db/prisma.js";
import { setRefreshCookie } from "../refresh-cookie.js";
import { randomId, sha256Hex, signAccessToken, signRefreshToken } from "../security.js";
import { clientIp, clientUserAgent, requestContextHashes } from "../request-context.js";
import { createAuthEvent } from "./audit-anchor.js";
import { chainClient } from "./chain/client.js";

type MfaRequest = {
  ip?: string;
  get(name: string): string | undefined;
  requestId?: string;
};

export interface MfaProofAttempt {
  challengeId: string;
  factorId: string;
  factorType: FactorType;
  userId: string;
}

function challengeContext(req: MfaRequest) {
  const ip = clientIp(req);
  const userAgent = clientUserAgent(req);
  return { ip, userAgent, ...requestContextHashes(req) };
}

function publicUser(user: {
  id: string;
  email: string;
  displayName: string;
  roles: unknown;
  createdAt: Date;
  lastLoginAt: Date | null;
}): PublicUser {
  return {
    id: user.id,
    email: user.email,
    displayName: user.displayName,
    roles: user.roles as PublicUser["roles"],
    mfaEnabled: true,
    createdAt: user.createdAt.toISOString(),
    lastLoginAt: user.lastLoginAt?.toISOString() ?? null,
  };
}

async function markChallengeExpired(challengeId: string): Promise<never> {
  await prisma.mfaChallenge.updateMany({
    where: { id: challengeId, status: ChallengeStatus.Pending },
    data: { status: ChallengeStatus.Expired },
  });
  throw new AppError("AUTH_007", 410, "Challenge expired");
}

async function assertFactorAvailableOnChain(factor: {
  userId: string;
  type: string;
  commitment?: string | null;
  merkleRoot?: string | null;
  zkAuthAnchorRoot?: string | null;
  walletBindingId?: string | null;
}) {
  if (!factor.walletBindingId) {
    throw new AppError("FACTOR_003", 403, "ZK factor requires a wallet binding");
  }
  const binding = await prisma.walletBinding.findUnique({ where: { id: factor.walletBindingId } });
  if (
    !binding ||
    binding.userId !== factor.userId ||
    binding.status !== "active" ||
    binding.chainId !== config.chainId
  ) {
    throw new AppError("FACTOR_003", 403, "Wallet binding is not available on the configured chain");
  }
  const owner = binding.address;
  if (factor.type === FactorType.ZkPasswordless && factor.commitment) {
    const active = await chainClient.commitmentRegistry.verify(factor.commitment, owner);
    if (active === false) {
      throw new AppError("FACTOR_003", 403, "ZKPass factor has been revoked on-chain");
    }
    if (active === null && config.isStrictBlockchainMode) {
      throw new AppError("BLOCKCHAIN_003", 503, "Chain state unavailable for ZKPass verification");
    }
  }

  if (factor.type === FactorType.ZkTotp) {
    // Epoch rotation never writes the chain, so after any rotation merkleRoot
    // is a DB-only value. The enrollment anchor is the factor's on-chain
    // identity; legacy rows without an anchor fall back to merkleRoot, which
    // for them is the last root that was registered on-chain.
    const anchorRoot = factor.zkAuthAnchorRoot ?? factor.merkleRoot;
    if (anchorRoot) {
      const active = await chainClient.merkleRootRegistry.verifyActiveRoot(anchorRoot, owner);
      if (active === false) {
        throw new AppError("FACTOR_003", 403, "zkAuth factor has been revoked on-chain");
      }
      if (active === null && config.isStrictBlockchainMode) {
        throw new AppError("BLOCKCHAIN_003", 503, "Chain state unavailable for zkAuth verification");
      }
    }
  }
}

async function loadPendingChallengeAndFactor(input: {
  challengeId: string;
  factorId: string;
  factorType: FactorType;
  req: MfaRequest;
}) {
  const challenge = await prisma.mfaChallenge.findUnique({ where: { id: input.challengeId } });
  if (!challenge) throw new AppError("AUTH_004", 404, "Challenge not found");
  if (challenge.status !== ChallengeStatus.Pending) {
    throw new AppError("AUTH_004", 400, "Challenge already consumed");
  }
  if (challenge.expiresAt <= new Date()) await markChallengeExpired(input.challengeId);

  const context = challengeContext(input.req);
  if (challenge.ipHash !== context.ipHash || challenge.userAgentHash !== context.userAgentHash) {
    throw new AppError("AUTH_004", 403, "Challenge context mismatch");
  }
  if (challenge.attempts >= MAX_MFA_ATTEMPTS) {
    throw new AppError("AUTH_008", 429, "Too many MFA attempts");
  }

  const factor = await prisma.factor.findUnique({ where: { id: input.factorId } });
  if (!factor || factor.userId !== challenge.userId || factor.type !== input.factorType) {
    throw new AppError("FACTOR_003", 403, "Factor not owned by user");
  }
  if (factor.status !== FactorStatus.Active) {
    throw new AppError("FACTOR_002", 400, "Factor is not active");
  }
  if (
    (factor.type === FactorType.ZkPasswordless && !factor.commitment) ||
    (factor.type === FactorType.ZkTotp && !factor.merkleRoot)
  ) {
    throw new AppError("FACTOR_003", 403, "Invalid factor");
  }
  await assertFactorAvailableOnChain(factor);
  return { challenge, factor };
}

/** Reserves an MFA attempt before a protocol verifier performs expensive proof work. */
export async function beginMfaProofAttempt(input: {
  challengeId: string;
  factorId: string;
  factorType: FactorType;
  req: MfaRequest;
}): Promise<MfaProofAttempt> {
  const { challenge } = await loadPendingChallengeAndFactor(input);
  const reserved = await prisma.mfaChallenge.updateMany({
    where: {
      id: challenge.id,
      status: ChallengeStatus.Pending,
      expiresAt: { gt: new Date() },
      attempts: { lt: MAX_MFA_ATTEMPTS },
    },
    data: { attempts: { increment: 1 } },
  });
  if (reserved.count !== 1) {
    await loadPendingChallengeAndFactor(input);
    throw new AppError("AUTH_004", 400, "Challenge unavailable");
  }
  return {
    challengeId: challenge.id,
    factorId: input.factorId,
    factorType: input.factorType,
    userId: challenge.userId,
  };
}

/** Consumes a proof-verified password challenge and creates its 2/2 session exactly once. */
export async function completeMfaChallenge(
  attempt: MfaProofAttempt,
  req: MfaRequest,
  res: Response
) {
  const context = challengeContext(req);
  const user = await prisma.user.findUnique({ where: { id: attempt.userId } });
  if (!user) throw new AppError("AUTH_001", 404, "User not found");

  const sessionId = randomId();
  const payload = { userId: user.id, email: user.email, roles: user.roles, sessionId };
  const accessToken = signAccessToken(payload);
  const refreshToken = signRefreshToken(payload);
  const consumedAt = new Date();

  await prisma.$transaction(async (tx) => {
    const factor = await tx.factor.findUnique({ where: { id: attempt.factorId } });
    if (
      !factor ||
      factor.userId !== attempt.userId ||
      factor.type !== attempt.factorType ||
      factor.status !== FactorStatus.Active
    ) {
      throw new AppError("FACTOR_003", 403, "Selected factor changed during verification");
    }
    await assertFactorAvailableOnChain(factor);

    const consumed = await tx.mfaChallenge.updateMany({
      where: {
        id: attempt.challengeId,
        userId: attempt.userId,
        status: ChallengeStatus.Pending,
        expiresAt: { gt: consumedAt },
      },
      data: { status: ChallengeStatus.Verified, consumedAt },
    });
    if (consumed.count !== 1) {
      throw new AppError("AUTH_004", 400, "Challenge already consumed");
    }

    await tx.session.create({
      data: {
        id: sessionId,
        userId: user.id,
        tokenHash: sha256Hex(refreshToken),
        factorsUsed: 2,
        factorsRequired: 2,
        ipHash: sha256Hex(context.ip),
        userAgentHash: sha256Hex(context.userAgent),
        expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
      },
    });
    await tx.user.update({ where: { id: user.id }, data: { lastLoginAt: consumedAt } });
  }, { isolationLevel: "Serializable" });

  await createAuthEvent(
    user.id,
    `factor.${attempt.factorType}.verify.success`,
    AuthEventOutcome.Success,
    undefined,
    req.requestId ?? randomId(),
    context.ip,
    context.userAgent
  );
  setRefreshCookie(res, refreshToken);

  return { accessToken, user: publicUser(user) };
}
