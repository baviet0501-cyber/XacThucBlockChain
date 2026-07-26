/**
 * Account recovery for users who can still prove the password step but can no
 * longer satisfy any ZK factor.
 *
 * Three populations reach this dead end and none of them can be helped by the
 * authenticated factor routes, because every one of those needs a session the
 * user cannot obtain:
 *   - a payload-v1 zkAuth factor whose tree has expired (rotation refuses v1);
 *   - a lost or replaced wallet, so the credential envelope can never be
 *     decrypted again;
 *   - a payload-v2 factor whose wallet no longer supports eth_decrypt, which
 *     the epoch continuity proof made unrotatable.
 *
 * The endpoint deliberately mints NO token. It tears the ZK factors down and
 * returns; the user then signs in with the password alone (a 1-of-1 session) and
 * enrolls again. That keeps a redeemed recovery code from ever standing in for a
 * second factor, which is what a recovery-scoped session would have risked.
 */

import type { Request, Router } from "express";
import {
  AppError,
  AuthEventOutcome,
  ChallengeStatus,
  FactorStatus,
  FactorType,
  MAX_MFA_ATTEMPTS,
} from "@blockchain-mfa/shared";
import { z } from "zod";
import { prisma } from "../db/prisma.js";
import { authGuard } from "../middleware/auth.js";
import { wrap } from "../middleware/async.js";
import {
  createRecoveryCodeHash,
  createRecoveryCodes,
  sha256Hex,
  verifyRecoveryCode,
} from "../security.js";
import { createAuthEvent } from "./audit-anchor.js";
import { chainClient } from "./chain/client.js";

const resetFactorsSchema = z.object({
  challengeId: z.string().uuid(),
  recoveryCode: z.string().min(4).max(64),
}).strict();

type RecoveryRequest = Pick<Request, "ip" | "get" | "requestId">;

function challengeContext(req: RecoveryRequest) {
  return {
    ipHash: sha256Hex(req.ip ?? "unknown"),
    userAgentHash: sha256Hex(req.get("user-agent") ?? "unknown"),
  };
}

/**
 * Reserve one attempt against the pending password challenge before doing any
 * bcrypt work, so redeeming shares the MFA attempt budget instead of offering an
 * unbounded oracle against 32-bit recovery codes.
 */
async function reserveRecoveryAttempt(challengeId: string, req: RecoveryRequest) {
  const challenge = await prisma.mfaChallenge.findUnique({ where: { id: challengeId } });
  if (!challenge) throw new AppError("AUTH_004", 404, "Challenge not found");
  if (challenge.status !== ChallengeStatus.Pending) {
    throw new AppError("AUTH_004", 400, "Challenge already consumed");
  }
  if (challenge.expiresAt <= new Date()) {
    throw new AppError("AUTH_007", 410, "Challenge expired");
  }

  const context = challengeContext(req);
  if (challenge.ipHash !== context.ipHash || challenge.userAgentHash !== context.userAgentHash) {
    throw new AppError("AUTH_004", 403, "Challenge context mismatch");
  }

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
    throw new AppError("AUTH_008", 429, "Too many MFA attempts");
  }

  return challenge;
}

/**
 * Best effort: the user has already proven they cannot reach their wallet, so
 * on-chain state is cleaned with the registry owner key when one is configured.
 * A failure here must not block the account from becoming usable again — the
 * factor rows are revoked either way and login no longer consults them.
 */
async function revokeOnChainBestEffort(
  factors: Array<{
    type: string;
    commitment: string | null;
    merkleRoot: string | null;
    zkAuthAnchorRoot: string | null;
    zkAuthPreviousRoot: string | null;
  }>,
  address: string
): Promise<void> {
  if (!chainClient.enabled) return;
  for (const factor of factors) {
    try {
      if (factor.type === FactorType.ZkPasswordless && factor.commitment) {
        await chainClient.commitmentRegistry.revoke(factor.commitment, address);
      } else if (factor.type === FactorType.ZkTotp) {
        // The anchor is the factor's on-chain identity. The merkleRoot and
        // previous-root revokes only matter for legacy rows whose per-epoch
        // roots were registered on-chain before the anchor design.
        const roots = new Set(
          [factor.zkAuthAnchorRoot, factor.merkleRoot, factor.zkAuthPreviousRoot]
            .filter((root): root is string => Boolean(root))
        );
        for (const root of roots) {
          await chainClient.merkleRootRegistry.revokeRoot(root, address);
        }
      }
    } catch (err) {
      console.warn("[recovery] on-chain revoke failed, continuing:", err);
    }
  }
}

export function registerRecoveryRoutes(router: Router): Router {
  router.post(
    "/auth/recovery/reset-factors",
    wrap(async (req, res) => {
      const { challengeId, recoveryCode } = resetFactorsSchema.parse(req.body);
      const challenge = await reserveRecoveryAttempt(challengeId, req);
      const userId = challenge.userId;

      const stored = await prisma.recoveryCode.findMany({
        where: { userId, usedAt: null },
      });

      let matched: { id: string } | null = null;
      for (const candidate of stored) {
        if (await verifyRecoveryCode(recoveryCode, candidate.codeHash)) {
          matched = { id: candidate.id };
          break;
        }
      }

      if (!matched) {
        await createAuthEvent(
          userId,
          "auth.recovery.denied",
          AuthEventOutcome.Failure,
          "RECOVERY_001",
          req.requestId,
          req.ip ?? "unknown",
          req.get("user-agent") ?? "unknown"
        );
        throw new AppError(
          stored.length === 0 ? "RECOVERY_002" : "RECOVERY_001",
          401,
          stored.length === 0
            ? "No recovery codes are available for this account"
            : "Invalid or already used recovery code"
        );
      }

      const factors = await prisma.factor.findMany({
        where: {
          userId,
          type: { in: [FactorType.ZkPasswordless, FactorType.ZkTotp] },
          status: { not: FactorStatus.Revoked },
        },
      });
      const binding = await prisma.walletBinding.findUnique({ where: { userId } });

      if (binding?.address) {
        await revokeOnChainBestEffort(factors, binding.address);
      }

      const now = new Date();
      await prisma.$transaction(async (tx) => {
        // Single-use: claim the code first so a concurrent request cannot reuse it.
        const claimed = await tx.recoveryCode.updateMany({
          where: { id: matched!.id, usedAt: null },
          data: { usedAt: now },
        });
        if (claimed.count !== 1) {
          throw new AppError("RECOVERY_001", 401, "Invalid or already used recovery code");
        }

        for (const factor of factors) {
          await tx.factor.update({
            where: { id: factor.id },
            data: { status: FactorStatus.Revoked, revokedAt: now },
          });
          await tx.factorCredentialEnvelope.deleteMany({ where: { factorId: factor.id } });
        }

        if (binding) {
          await tx.walletBinding.update({
            where: { id: binding.id },
            data: { status: "revoked", revokedAt: now },
          });
        }

        // The challenge is spent whether or not a session follows, and every
        // existing session is dropped because the account's factor set changed.
        await tx.mfaChallenge.updateMany({
          where: { id: challenge.id },
          data: { status: ChallengeStatus.Expired },
        });
        await tx.session.updateMany({
          where: { userId, revokedAt: null },
          data: { revokedAt: now },
        });
      });

      await createAuthEvent(
        userId,
        "auth.recovery.factors_reset",
        AuthEventOutcome.Success,
        undefined,
        req.requestId,
        req.ip ?? "unknown",
        req.get("user-agent") ?? "unknown"
      );

      res.json({
        status: "factors_reset",
        factorsRevoked: factors.length,
        walletUnbound: Boolean(binding),
      });
    })
  );

  // Users who enrolled before recovery codes were issued for their factor type
  // have none at all, which would leave them with no exit later.
  router.post(
    "/factors/recovery-codes/regenerate",
    authGuard,
    wrap(async (req, res) => {
      const userId = req.user!.userId;
      const active = await prisma.factor.count({
        where: {
          userId,
          type: { in: [FactorType.ZkPasswordless, FactorType.ZkTotp] },
          status: FactorStatus.Active,
        },
      });
      if (active === 0) {
        throw new AppError("RECOVERY_002", 409, "Recovery codes require an active ZK factor");
      }

      const recoveryCodes = createRecoveryCodes();
      await prisma.$transaction(async (tx) => {
        await tx.recoveryCode.deleteMany({ where: { userId, usedAt: null } });
        await tx.recoveryCode.createMany({
          data: await Promise.all(
            recoveryCodes.map(async (code) => ({
              userId,
              codeHash: await createRecoveryCodeHash(code),
            }))
          ),
        });
      });

      await createAuthEvent(
        userId,
        "auth.recovery.codes_regenerated",
        AuthEventOutcome.Success,
        undefined,
        req.requestId,
        req.ip ?? "unknown",
        req.get("user-agent") ?? "unknown"
      );

      res.json({ recoveryCodes });
    })
  );

  return router;
}
