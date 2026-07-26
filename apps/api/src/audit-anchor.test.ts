import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./db/prisma.js", () => ({
  prisma: {
    authEvent: {
      findMany: vi.fn(),
      update: vi.fn(),
      updateMany: vi.fn(async () => ({ count: 1 })),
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

  it("leases a row before sending, and hides it from the reconcile query", async () => {
    vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
    (prisma.authEvent.findMany as any).mockResolvedValue([
      {
        id: "evt-4",
        eventHash: "0x" + "4".repeat(64),
        createdAt: new Date("2026-06-30T09:56:00.000Z"),
        anchorAttempts: 0,
      },
    ]);
    (chainClient.auditTrail.anchorEvent as any).mockResolvedValue("0x" + "c".repeat(64));
    (chainClient.waitForTx as any).mockResolvedValue({ blockNumber: 13, status: "success" });
    (prisma.authEvent.update as any).mockResolvedValue({});
    (prisma.auditAnchor.upsert as any).mockResolvedValue({});

    await reconcileAuditAnchors(10);

    expect(prisma.authEvent.updateMany).toHaveBeenCalledWith({
      where: {
        id: "evt-4",
        anchorStatus: { in: ["queued", "failed"] },
        OR: [
          { nextAnchorAttemptAt: null },
          { nextAnchorAttemptAt: { lte: new Date("2026-06-30T10:00:00.000Z") } },
        ],
      },
      // Five minutes ahead, so the reconcile query's lte-now filter skips this
      // row while the transaction is in flight.
      data: { nextAnchorAttemptAt: new Date("2026-06-30T10:05:00.000Z") },
    });
    // The claim must not touch the attempt counter — the terminal write owns it.
    const claim = (prisma.authEvent.updateMany as any).mock.calls[0][0];
    expect(claim.data.anchorAttempts).toBeUndefined();
  });

  it("sends no transaction for a row another attempt already holds", async () => {
    vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
    (prisma.authEvent.findMany as any).mockResolvedValue([
      {
        id: "evt-5",
        eventHash: "0x" + "5".repeat(64),
        createdAt: new Date("2026-06-30T09:55:00.000Z"),
        anchorAttempts: 0,
      },
      {
        id: "evt-6",
        eventHash: "0x" + "6".repeat(64),
        createdAt: new Date("2026-06-30T09:54:00.000Z"),
        anchorAttempts: 0,
      },
    ]);
    // Second row lost the race — another worker or the per-event send took it
    // between our findMany and our claim.
    (prisma.authEvent.updateMany as any)
      .mockResolvedValueOnce({ count: 1 })
      .mockResolvedValueOnce({ count: 0 });
    (chainClient.auditTrail.anchorEvent as any).mockResolvedValue("0x" + "d".repeat(64));
    (chainClient.waitForTx as any).mockResolvedValue({ blockNumber: 14, status: "success" });
    (prisma.authEvent.update as any).mockResolvedValue({});
    (prisma.auditAnchor.upsert as any).mockResolvedValue({});

    const summary = await reconcileAuditAnchors(10);

    expect(chainClient.auditTrail.anchorEvent).toHaveBeenCalledTimes(1);
    expect(chainClient.auditTrail.anchorEvent).toHaveBeenCalledWith("0x" + "5".repeat(64));
    // Reporting the skipped row as retried would claim work that never happened.
    expect(summary).toMatchObject({ retried: 1, anchored: 1, failed: 0 });
    expect(prisma.authEvent.update).toHaveBeenCalledTimes(1);
    expect(prisma.authEvent.update).not.toHaveBeenCalledWith(
      expect.objectContaining({ where: { id: "evt-6" } })
    );
  });
});
