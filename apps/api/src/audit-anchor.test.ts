import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./db/prisma.js", () => ({
  prisma: {
    authEvent: {
      findMany: vi.fn(),
      update: vi.fn(),
    },
    auditAnchor: {
      upsert: vi.fn(),
    },
  },
}));

vi.mock("./modules/chain/client.js", () => ({
  chainClient: {
    get enabled() {
      return false;
    },
    waitForTx: vi.fn(async () => ({ blockNumber: 1, status: "success" })),
    auditTrail: {
      anchorEvent: vi.fn(async () => null),
      verifyEvent: vi.fn(async () => false),
    },
  },
}));

import { prisma } from "./db/prisma.js";
import { chainClient } from "./modules/chain/client.js";
import { reconcileAuditAnchors } from "./modules/audit-anchor.js";

describe("audit anchor retry backoff", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-06-30T10:00:00.000Z"));
  });

  it("should retry only due events and schedule next attempt after failure", async () => {
    vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
    (prisma.authEvent.findMany as any).mockResolvedValue([
      {
        id: "evt-1",
        eventHash: "0x" + "1".repeat(64),
        createdAt: new Date("2026-06-30T09:59:00.000Z"),
      },
    ]);
    (chainClient.auditTrail.anchorEvent as any).mockResolvedValue("0x" + "a".repeat(64));
    (chainClient.waitForTx as any).mockResolvedValue({
      blockNumber: 11,
      status: "failed",
    });
    (prisma.authEvent.update as any).mockResolvedValue({});
    (prisma.auditAnchor.upsert as any).mockResolvedValue({});

    const summary = await reconcileAuditAnchors(10);

    expect(summary.failed).toBe(1);
    expect(prisma.authEvent.findMany).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          anchorStatus: {
            in: ["queued", "failed"],
          },
          OR: expect.arrayContaining([
            { nextAnchorAttemptAt: null },
            { nextAnchorAttemptAt: { lte: new Date("2026-06-30T10:00:00.000Z") } },
          ]),
        }),
      })
    );
    expect(prisma.authEvent.update).toHaveBeenCalledWith({
      where: { id: "evt-1" },
      data: expect.objectContaining({
        anchorStatus: "failed",
        anchorAttempts: { increment: 1 },
        lastAnchorAttemptAt: new Date("2026-06-30T10:00:00.000Z"),
        nextAnchorAttemptAt: new Date("2026-06-30T10:01:00.000Z"),
        anchorError: "tx reverted",
        txHash: "0x" + "a".repeat(64),
      }),
    });
  });

  it('should treat "already anchored" revert as anchored terminal state', async () => {
    vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
    (prisma.authEvent.findMany as any).mockResolvedValue([
      {
        id: "evt-2",
        eventHash: "0x" + "2".repeat(64),
        createdAt: new Date("2026-06-30T09:58:00.000Z"),
        anchorAttempts: 4,
      },
    ]);
    (chainClient.auditTrail.anchorEvent as any).mockRejectedValue(
      new Error("execution reverted: AuthAuditTrail: already anchored")
    );
    (prisma.authEvent.update as any).mockResolvedValue({});
    (prisma.auditAnchor.upsert as any).mockResolvedValue({});

    const summary = await reconcileAuditAnchors(10);

    expect(summary.anchored).toBe(1);
    expect(summary.failed).toBe(0);
    expect(prisma.authEvent.update).toHaveBeenCalledWith({
      where: { id: "evt-2" },
      data: expect.objectContaining({
        anchorStatus: "anchored",
        anchorAttempts: { increment: 1 },
        lastAnchorAttemptAt: new Date("2026-06-30T10:00:00.000Z"),
        nextAnchorAttemptAt: null,
        anchorError: null,
      }),
    });
  });

  it("should treat failed receipt with on-chain event present as anchored", async () => {
    vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
    (prisma.authEvent.findMany as any).mockResolvedValue([
      {
        id: "evt-3",
        eventHash: "0x" + "3".repeat(64),
        createdAt: new Date("2026-06-30T09:57:00.000Z"),
        anchorAttempts: 1,
      },
    ]);
    (chainClient.auditTrail.anchorEvent as any).mockResolvedValue("0x" + "b".repeat(64));
    (chainClient.waitForTx as any).mockResolvedValue({
      blockNumber: 12,
      status: "failed",
    });
    (chainClient.auditTrail.verifyEvent as any).mockResolvedValue(true);
    (prisma.authEvent.update as any).mockResolvedValue({});
    (prisma.auditAnchor.upsert as any).mockResolvedValue({});

    const summary = await reconcileAuditAnchors(10);

    expect(summary.anchored).toBe(1);
    expect(summary.failed).toBe(0);
    expect(prisma.authEvent.update).toHaveBeenCalledWith({
      where: { id: "evt-3" },
      data: expect.objectContaining({
        anchorStatus: "anchored",
        anchorAttempts: { increment: 1 },
        lastAnchorAttemptAt: new Date("2026-06-30T10:00:00.000Z"),
        nextAnchorAttemptAt: null,
        txHash: "0x" + "b".repeat(64),
        anchorError: null,
      }),
    });
  });
});
