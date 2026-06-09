import type { AuthEventOutcome } from "@prisma/client";
import type { BlockchainAuditService } from "../blockchain.js";
import type { PrismaClientInstance } from "../db/prisma.js";
import {
  bytes32Hash,
  createAuditEventHash,
  hashRequestMetadata,
  randomId
} from "../security.js";

export type PublicAuditEvent = {
  id: string;
  userId?: string;
  eventType: string;
  eventHash: string;
  txHash: string;
  outcome: "success" | "failure";
  reason?: string;
  occurredAt: string;
  chainMode: "evm" | "simulated" | "failed";
  anchorStatus: "queued" | "anchored" | "simulated" | "failed";
  blockNumber?: number;
};

export type AuditDraft = {
  eventType: string;
  actorUserId?: string;
  userCommitmentSource: string;
  factor: "password" | "totp" | "totp-enrollment" | "refresh" | "logout";
  requestId: string;
  outcome: "success" | "failure";
  reason?: string;
  ip?: string;
  userAgent?: string;
};

const outcomeCode = (outcome: "success" | "failure") => (outcome === "success" ? 1 : 0);

const anchorStatusFromMode = (mode: "evm" | "simulated" | "failed") => {
  if (mode === "evm") {
    return "anchored" as const;
  }

  return mode;
};

export const toPublicAudit = (event: {
  id: string;
  actorUserId: string | null;
  eventType: string;
  eventHash: string;
  txHash: string | null;
  outcome: AuthEventOutcome;
  reason: string | null;
  createdAt: Date;
  anchorStatus: string;
  blockNumber: number | null;
  anchorError: string | null;
}): PublicAuditEvent => ({
  id: event.id,
  userId: event.actorUserId ?? undefined,
  eventType: event.eventType,
  eventHash: event.eventHash,
  txHash: event.txHash ?? bytes32Hash(`queued:${event.eventHash}`),
  outcome: event.outcome,
  reason: event.reason ?? event.anchorError ?? undefined,
  occurredAt: event.createdAt.toISOString(),
  chainMode:
    event.anchorStatus === "anchored" ? "evm" : event.anchorStatus === "failed" ? "failed" : "simulated",
  anchorStatus: event.anchorStatus as PublicAuditEvent["anchorStatus"],
  blockNumber: event.blockNumber ?? undefined
});

export class AuditService {
  constructor(
    private readonly prisma: PrismaClientInstance,
    private readonly blockchain: BlockchainAuditService
  ) {}

  async create(draft: AuditDraft): Promise<PublicAuditEvent> {
    const occurredAt = new Date().toISOString();
    const ipHash = hashRequestMetadata(draft.ip);
    const userAgentHash = hashRequestMetadata(draft.userAgent);
    const userCommitment = bytes32Hash(`user:${draft.userCommitmentSource}`);
    const factorCommitment = bytes32Hash(`factor:${draft.factor}`);
    const requestCommitment = bytes32Hash(`request:${draft.requestId}`);
    const eventHash = createAuditEventHash({
      userCommitment,
      factorCommitment,
      requestCommitment,
      outcome: draft.outcome,
      occurredAt,
      ipHash,
      userAgentHash
    });
    const anchor = await this.blockchain.anchor({
      eventHash,
      userCommitment,
      factorCommitment,
      requestCommitment,
      outcomeCode: outcomeCode(draft.outcome)
    });
    const authEvent = await this.prisma.authEvent.create({
      data: {
        id: randomId(),
        eventType: draft.eventType,
        actorUserId: draft.actorUserId,
        outcome: draft.outcome,
        reason: draft.reason,
        eventHash,
        userCommitment,
        factorCommitment,
        requestCommitment,
        requestId: draft.requestId,
        ipHash,
        userAgentHash,
        anchorStatus: anchorStatusFromMode(anchor.chainMode),
        txHash: anchor.txHash,
        blockNumber: anchor.blockNumber,
        anchorError: anchor.error,
        createdAt: new Date(occurredAt),
        anchor: {
          create: {
            mode: anchor.chainMode,
            txHash: anchor.txHash,
            blockNumber: anchor.blockNumber
          }
        }
      }
    });

    return toPublicAudit(authEvent);
  }

  async latest(limit = 25) {
    const events = await this.prisma.authEvent.findMany({
      orderBy: { createdAt: "desc" },
      take: limit
    });

    return events.map(toPublicAudit);
  }

  async latestForUser(userId: string, limit = 10) {
    const events = await this.prisma.authEvent.findMany({
      where: { actorUserId: userId },
      orderBy: { createdAt: "desc" },
      take: limit
    });

    return events.map(toPublicAudit);
  }
}
