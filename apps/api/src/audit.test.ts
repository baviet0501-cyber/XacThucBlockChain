import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("./db/prisma.js", () => ({
  prisma: {
    session: { findFirst: vi.fn() },
    authEvent: {
      findMany: vi.fn(),
      findUnique: vi.fn(),
      update: vi.fn(),
      updateMany: vi.fn(async () => ({ count: 1 })),
      create: vi.fn(),
      count: vi.fn(),
      groupBy: vi.fn(),
    },
    auditAnchor: { findMany: vi.fn(), upsert: vi.fn() },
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
    },
  },
}));

import request from "supertest";
import { createApp } from "./app.js";

describe("Audit API", () => {
  let app: any;

  beforeEach(async () => {
    vi.clearAllMocks();
    const { prisma } = await import("./db/prisma.js");
    (prisma.session.findFirst as any).mockImplementation((args: any) =>
      Promise.resolve({
        id: args.where.id,
        userId: args.where.userId,
        revokedAt: null,
        expiresAt: new Date(Date.now() + 60_000),
      })
    );
    app = createApp();
  });

  describe("GET /v1/audit/events", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app).get("/v1/audit/events");
      expect(res.status).toBe(401);
    });

    it("should return events with valid JWT", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { signAccessToken } = await import("./security.js");
      const token = signAccessToken({ userId: "test", email: "test@test.com", roles: ["admin"], sessionId: "s1" });

      (prisma.authEvent.count as any).mockResolvedValue(1);
      (prisma.authEvent.findMany as any).mockResolvedValue([
        { id: "e1", eventType: "auth.login.success", actorUserId: "u1", outcome: "success",
          reason: null, anchorStatus: "simulated", txHash: null, proofHash: null, merkleRoot: null,
          eventHash: "0xh", userCommitment: "0xuc", factorCommitment: "0xfc",
          requestCommitment: "0xrc", requestId: "r1", ipHash: "0xip", userAgentHash: "0xua",
          createdAt: new Date(), actor: { id: "u1", email: "t@t.com" }, anchor: null },
      ]);

      const res = await request(app).get("/v1/audit/events").set("Authorization", `Bearer ${token}`);
      expect(res.status).toBe(200);
      expect(res.body.events).toBeDefined();
    });
  });

  describe("GET /v1/audit/events/:id", () => {
    it("should return 404 for non-existent event with valid JWT", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { signAccessToken } = await import("./security.js");
      const token = signAccessToken({ userId: "test", email: "test@test.com", roles: ["admin"], sessionId: "s1" });

      (prisma.authEvent.findUnique as any).mockResolvedValue(null);

      const res = await request(app)
        .get("/v1/audit/events/00000000-0000-0000-0000-000000000000")
        .set("Authorization", `Bearer ${token}`);

      expect(res.status).toBe(404);
    });

    it("should hide another user's event from non-admin users", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { signAccessToken } = await import("./security.js");
      const token = signAccessToken({ userId: "user-2", email: "user2@test.com", roles: ["member"], sessionId: "s1" });

      (prisma.authEvent.findUnique as any).mockResolvedValue({
        id: "e1",
        actorUserId: "user-1",
        actor: { id: "user-1", email: "user1@test.com" },
        anchor: null,
      });

      const res = await request(app)
        .get("/v1/audit/events/00000000-0000-0000-0000-000000000000")
        .set("Authorization", `Bearer ${token}`);

      expect(res.status).toBe(404);
    });
  });

  describe("GET /v1/audit/stats", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app).get("/v1/audit/stats");
      expect(res.status).toBe(401);
    });

    it("should return queued, due, and scheduled retry metrics for admins", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { signAccessToken } = await import("./security.js");
      const token = signAccessToken({
        userId: "admin-1",
        email: "admin@test.com",
        roles: ["admin"],
        sessionId: "s1",
      });

      (prisma.authEvent.count as any)
        .mockResolvedValueOnce(10)
        .mockResolvedValueOnce(7)
        .mockResolvedValueOnce(3)
        .mockResolvedValueOnce(4)
        .mockResolvedValueOnce(2)
        .mockResolvedValueOnce(1)
        .mockResolvedValueOnce(2)
        .mockResolvedValueOnce(1)
        .mockResolvedValueOnce(3);
      (prisma.authEvent.groupBy as any).mockResolvedValue([]);

      const res = await request(app)
        .get("/v1/audit/stats")
        .set("Authorization", `Bearer ${token}`);

      expect(res.status).toBe(200);
      expect(res.body.totalEvents).toBe(10);
      expect(res.body.anchoredCount).toBe(4);
      expect(res.body.simulatedCount).toBe(2);
      expect(res.body.failedCount).toBe(3);
      expect(res.body.retryDueCount).toBe(2);
      expect(res.body.retryScheduledCount).toBe(1);
      expect(res.body.queuedCount).toBe(3);
      const countCalls = (prisma.authEvent.count as any).mock.calls;
      expect(countCalls[3][0].where).toMatchObject({
        anchorStatus: "anchored",
        outcome: "success",
      });
    });
  });

  describe("POST /v1/audit/reconcile", () => {
    it("should reject non-admin users", async () => {
      const { signAccessToken } = await import("./security.js");
      const token = signAccessToken({ userId: "user-1", email: "user@test.com", roles: ["member"], sessionId: "s1" });

      const res = await request(app)
        .post("/v1/audit/reconcile")
        .set("Authorization", `Bearer ${token}`)
        .send({});

      expect(res.status).toBe(403);
    });

    it("should retry queued and failed anchors for admins", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { signAccessToken } = await import("./security.js");
      const { chainClient } = await import("./modules/chain/client.js");
      const token = signAccessToken({ userId: "admin-1", email: "admin@test.com", roles: ["admin"], sessionId: "s1" });

      vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
      (prisma.authEvent.findMany as any).mockResolvedValue([
        { id: "evt-1", eventHash: "0x" + "1".repeat(64), createdAt: new Date() },
        { id: "evt-2", eventHash: "0x" + "2".repeat(64), createdAt: new Date() },
      ]);
      (chainClient.auditTrail.anchorEvent as any)
        .mockResolvedValueOnce("0x" + "a".repeat(64))
        .mockResolvedValueOnce("0x" + "b".repeat(64));
      (chainClient.waitForTx as any)
        .mockResolvedValueOnce({ blockNumber: 11, status: "success" })
        .mockResolvedValueOnce({ blockNumber: 12, status: "failed" });
      (prisma.authEvent.update as any).mockResolvedValue({});
      (prisma.auditAnchor.upsert as any).mockResolvedValue({});

      const res = await request(app)
        .post("/v1/audit/reconcile")
        .set("Authorization", `Bearer ${token}`)
        .send({ limit: 10 });

      expect(res.status).toBe(200);
      expect(res.body.status).toBe("ok");
      expect(res.body.retried).toBe(2);
      expect(res.body.anchored).toBe(1);
      expect(res.body.failed).toBe(1);
      expect(chainClient.auditTrail.anchorEvent).toHaveBeenCalledTimes(2);
      expect(prisma.auditAnchor.upsert).toHaveBeenCalledTimes(2);
    });
  });
});
