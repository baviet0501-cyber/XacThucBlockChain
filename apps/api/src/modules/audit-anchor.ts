import { prisma } from "../db/prisma.js";
import { config } from "../config.js";
import { chainClient } from "./chain/client.js";
import {
  AuditAnchorStatus,
  AuthEventOutcome,
} from "@blockchain-mfa/shared";
import { sha256Hex } from "../security.js";

const AUDIT_RETRY_BASE_MS = 60_000;
const AUDIT_RETRY_MAX_MS = 60 * 60_000;

/**
 * How long a claimed row stays hidden from other anchor attempts. Comfortably
 * longer than a send plus a receipt wait, short enough that a process killed
 * mid-send has its row picked up again without operator action.
 */
const ANCHOR_LEASE_MS = 5 * 60_000;

function computeNextRetryDelayMs(nextAttemptNumber: number) {
  return Math.min(
    AUDIT_RETRY_BASE_MS * 2 ** Math.max(nextAttemptNumber - 1, 0),
    AUDIT_RETRY_MAX_MS
  );
}

function isAlreadyAnchoredError(err: unknown) {
  return (
    err instanceof Error &&
    err.message.toLowerCase().includes("already anchored")
  );
}

function recordAuditAnchor(
  eventId: string,
  mode: string,
  extra: {
    txHash?: string | null;
    blockNumber?: number | null;
    chainId?: number | null;
    contractAddress?: string | null;
  } = {}
) {
  return Promise.resolve(
    prisma.auditAnchor.upsert({
      where: { authEventId: eventId },
      update: {
        mode,
        txHash: extra.txHash ?? null,
        blockNumber: extra.blockNumber ?? null,
        chainId: extra.chainId ?? null,
        contractAddress: extra.contractAddress ?? null,
      },
      create: {
        authEventId: eventId,
        mode,
        txHash: extra.txHash ?? null,
        blockNumber: extra.blockNumber ?? null,
        chainId: extra.chainId ?? null,
        contractAddress: extra.contractAddress ?? null,
      },
    })
  ).catch((e) => console.warn("[audit] anchor record upsert failed:", e));
}

function markAuditEvent(
  eventId: string,
  status: AuditAnchorStatus,
  extra: Record<string, unknown> = {}
) {
  return Promise.resolve(
    prisma.authEvent.update({
      where: { id: eventId },
      data: { anchorStatus: status, ...extra },
    })
  ).catch((e) => console.warn("[audit] status update failed:", e));
}

/**
 * Take the row before spending a transaction on it.
 *
 * Three paths reach anchorAuditEventNow concurrently — the fire-and-forget send
 * that createAuthEvent starts, the interval worker, and the admin reconcile
 * route — and until now none of them wrote anything to the row before sending.
 * The reconcile query matches on `nextAnchorAttemptAt <= now`, so a row whose
 * first transaction was still waiting for its receipt looked exactly like a row
 * nobody had touched, and the worker anchored it a second time. The contract's
 * "already anchored" revert caught that only after the gas was spent, and not
 * at all while the first transaction was unmined.
 *
 * Pushing `nextAnchorAttemptAt` into the future takes the row out of that query
 * for the lease window, which is why no new status value — and so no migration
 * — is needed. The claim deliberately leaves `anchorAttempts` alone: attempts
 * are counted once per outcome by the terminal write, and incrementing here
 * would inflate the retry backoff on every claim.
 */
async function claimAuditEvent(eventId: string, now: Date): Promise<boolean> {
  const claimed = await prisma.authEvent.updateMany({
    where: {
      id: eventId,
      anchorStatus: {
        in: [AuditAnchorStatus.Queued, AuditAnchorStatus.Failed],
      },
      OR: [
        { nextAnchorAttemptAt: null },
        { nextAnchorAttemptAt: { lte: now } },
      ],
    },
    data: { nextAnchorAttemptAt: new Date(now.getTime() + ANCHOR_LEASE_MS) },
  });
  return claimed.count === 1;
}

async function anchorAuditEventNow(
  eventId: string,
  eventHash: string,
  currentAttempts = 0
): Promise<AuditAnchorStatus> {
  const attemptedAt = new Date();
  const nextAttemptNumber = currentAttempts + 1;

  if (!(await claimAuditEvent(eventId, attemptedAt))) {
    // Another attempt holds the lease, or the row already reached a terminal
    // status. Either way this caller must not send a transaction for it.
    return AuditAnchorStatus.Queued;
  }

  if (!chainClient.enabled) {
    await markAuditEvent(eventId, AuditAnchorStatus.Simulated, {
      anchorAttempts: { increment: 1 },
      lastAnchorAttemptAt: attemptedAt,
      nextAnchorAttemptAt: null,
      txHash: null,
      blockNumber: null,
      chainId: null,
      anchorError: null,
    });
    await recordAuditAnchor(eventId, "simulated");
    return AuditAnchorStatus.Simulated;
  }

  try {
    const txHash = await chainClient.auditTrail.anchorEvent(eventHash);
    if (!txHash) {
      await markAuditEvent(eventId, AuditAnchorStatus.Simulated, {
        anchorAttempts: { increment: 1 },
        lastAnchorAttemptAt: attemptedAt,
        nextAnchorAttemptAt: null,
        txHash: null,
        blockNumber: null,
        chainId: null,
        anchorError: null,
      });
      await recordAuditAnchor(eventId, "simulated");
      return AuditAnchorStatus.Simulated;
    }

    const receipt = await chainClient.waitForTx(txHash);
    if (receipt?.status === "success") {
      await markAuditEvent(eventId, AuditAnchorStatus.Anchored, {
        anchorAttempts: { increment: 1 },
        lastAnchorAttemptAt: attemptedAt,
        nextAnchorAttemptAt: null,
        txHash,
        blockNumber: receipt.blockNumber,
        chainId: config.chainId,
        anchorError: null,
      });
      await recordAuditAnchor(eventId, "evm", {
        txHash,
        blockNumber: receipt.blockNumber,
        chainId: config.chainId,
        contractAddress: config.auditContractAddress ?? null,
      });
      return AuditAnchorStatus.Anchored;
    }

    const existsOnChain = await chainClient.auditTrail.verifyEvent(eventHash);
    if (existsOnChain) {
      await markAuditEvent(eventId, AuditAnchorStatus.Anchored, {
        anchorAttempts: { increment: 1 },
        lastAnchorAttemptAt: attemptedAt,
        nextAnchorAttemptAt: null,
        txHash,
        chainId: config.chainId,
        anchorError: null,
      });
      await recordAuditAnchor(eventId, "evm", {
        txHash,
        chainId: config.chainId,
        contractAddress: config.auditContractAddress ?? null,
      });
      return AuditAnchorStatus.Anchored;
    }

    await markAuditEvent(eventId, AuditAnchorStatus.Failed, {
      anchorAttempts: { increment: 1 },
      lastAnchorAttemptAt: attemptedAt,
      nextAnchorAttemptAt: new Date(
        attemptedAt.getTime() + computeNextRetryDelayMs(nextAttemptNumber)
      ),
      txHash,
      anchorError: receipt ? "tx reverted" : "tx receipt timeout",
    });
    await recordAuditAnchor(eventId, "failed", {
      txHash,
      chainId: config.chainId,
      contractAddress: config.auditContractAddress ?? null,
    });
    return AuditAnchorStatus.Failed;
  } catch (err) {
    if (isAlreadyAnchoredError(err)) {
      await markAuditEvent(eventId, AuditAnchorStatus.Anchored, {
        anchorAttempts: { increment: 1 },
        lastAnchorAttemptAt: attemptedAt,
        nextAnchorAttemptAt: null,
        anchorError: null,
      });
      await recordAuditAnchor(eventId, "evm", {
        chainId: config.chainId,
        contractAddress: config.auditContractAddress ?? null,
      });
      return AuditAnchorStatus.Anchored;
    }

    await markAuditEvent(eventId, AuditAnchorStatus.Failed, {
      anchorAttempts: { increment: 1 },
      lastAnchorAttemptAt: attemptedAt,
      nextAnchorAttemptAt: new Date(
        attemptedAt.getTime() + computeNextRetryDelayMs(nextAttemptNumber)
      ),
      anchorError:
        err instanceof Error
          ? err.message.slice(0, 500)
          : String(err).slice(0, 500),
    });
    await recordAuditAnchor(eventId, "failed", {
      chainId: config.chainId,
      contractAddress: config.auditContractAddress ?? null,
    });
    return AuditAnchorStatus.Failed;
  }
}

export function anchorEventAsync(eventId: string | undefined, eventHash: string) {
  if (!eventId) return;
  // Anchoring is best-effort bookkeeping running outside the request. Since the
  // lease claim can now reject on its own (a database problem, not an anchoring
  // one), swallow it here rather than surfacing an unhandled rejection.
  void anchorAuditEventNow(eventId, eventHash).catch((err) =>
    console.warn("[audit] anchor attempt failed:", err)
  );
}

export async function reconcileAuditAnchors(limit = 25) {
  const now = new Date();
  const pendingEvents = await prisma.authEvent.findMany({
    where: {
      anchorStatus: {
        in: [AuditAnchorStatus.Queued, AuditAnchorStatus.Failed],
      },
      OR: [
        { nextAnchorAttemptAt: null },
        { nextAnchorAttemptAt: { lte: now } },
      ],
    },
    orderBy: { createdAt: "asc" },
    take: limit,
  });

  const summary = {
    retried: 0,
    anchored: 0,
    simulated: 0,
    failed: 0,
  };

  for (const event of pendingEvents) {
    const status = await anchorAuditEventNow(
      event.id,
      event.eventHash,
      event.anchorAttempts ?? 0
    );
    // Still Queued means the claim went to someone else between this query and
    // the attempt. Counting it as retried would report work never done.
    if (status === AuditAnchorStatus.Queued) continue;
    summary.retried += 1;
    if (status === AuditAnchorStatus.Anchored) summary.anchored += 1;
    if (status === AuditAnchorStatus.Simulated) summary.simulated += 1;
    if (status === AuditAnchorStatus.Failed) summary.failed += 1;
  }

  return summary;
}

export function createAuthEvent(
  userId: string | undefined,
  eventType: string,
  outcome: AuthEventOutcome,
  reason: string | undefined,
  requestId: string,
  ip: string,
  userAgent: string,
  opts?: { proofHash?: string; merkleRoot?: string }
) {
  const ipHash = sha256Hex(ip || "unknown");
  const uaHash = sha256Hex(userAgent || "unknown");
  const userCommitment = sha256Hex(`${userId ?? "anon"}:${eventType}`);
  const factorCommitment = sha256Hex(`${eventType}:${outcome}`);
  const requestCommitment = sha256Hex(`${requestId}:${ipHash}`);
  const eventHash = sha256Hex(
    `${eventType}:${userId ?? "anon"}:${outcome}:${requestId}:${Date.now()}`
  );

  return Promise.resolve(
    prisma.authEvent.create({
      data: {
        eventType,
        actorUserId: userId ?? null,
        outcome,
        reason,
        eventHash,
        userCommitment,
        factorCommitment,
        requestCommitment,
        requestId,
        ipHash,
        userAgentHash: uaHash,
        proofHash: opts?.proofHash,
        merkleRoot: opts?.merkleRoot,
        anchorStatus: AuditAnchorStatus.Queued,
        nextAnchorAttemptAt: new Date(),
      },
    })
  )
    .then((event) => {
      anchorEventAsync(event?.id, eventHash);
      return event;
    })
    .catch((err) => {
      console.warn("[audit] createAuthEvent create failed:", err);
    });
}
