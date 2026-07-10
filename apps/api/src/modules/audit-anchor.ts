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

async function anchorAuditEventNow(
  eventId: string,
  eventHash: string,
  currentAttempts = 0
): Promise<AuditAnchorStatus> {
  const attemptedAt = new Date();
  const nextAttemptNumber = currentAttempts + 1;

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
  void anchorAuditEventNow(eventId, eventHash);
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
    retried: pendingEvents.length,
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
