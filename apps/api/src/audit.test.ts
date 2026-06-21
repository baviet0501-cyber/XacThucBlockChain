import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("./db/prisma.js", () => ({
  prisma: {
    authEvent: {
      findMany: vi.fn(),
      findUnique: vi.fn(),
      count: vi.fn(),
      groupBy: vi.fn(),
    },
    auditAnchor: { findMany: vi.fn() },
  },
}));

import request from "supertest";
import { createApp } from "./app.js";

describe("Audit API", () => {
  let app: any;

  beforeEach(() => {
    vi.clearAllMocks();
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
  });

  describe("GET /v1/audit/stats", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app).get("/v1/audit/stats");
      expect(res.status).toBe(401);
    });
  });
});
