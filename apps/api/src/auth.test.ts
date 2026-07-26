import { describe, it, expect, vi, beforeEach } from "vitest";

// Mock Prisma
vi.mock("./db/prisma.js", () => ({
  prisma: {
    user: {
      findUnique: vi.fn(),
      findFirst: vi.fn(),
      create: vi.fn(),
      update: vi.fn(),
    },
    walletBinding: { findUnique: vi.fn() },
    credential: { findFirst: vi.fn() },
    factor: { findUnique: vi.fn(), findFirst: vi.fn(), create: vi.fn(), update: vi.fn(), findMany: vi.fn() },
    recoveryCode: { createMany: vi.fn() },
    session: { create: vi.fn(), findFirst: vi.fn(), updateMany: vi.fn() },
    mfaChallenge: {
      create: vi.fn(),
      findUnique: vi.fn(),
      update: vi.fn(),
      updateMany: vi.fn(),
    },
    authEvent: { create: vi.fn(), updateMany: vi.fn(async () => ({ count: 1 })), findMany: vi.fn(), findUnique: vi.fn(), count: vi.fn(), groupBy: vi.fn() },
    auditAnchor: { create: vi.fn(), upsert: vi.fn() },
    contractState: { findMany: vi.fn() },
  },
}));

// Mock config
vi.mock("./config.js", () => ({
  config: {
    appEncryptionKey: "test-key-32-bytes-long-for-testing!",
    jwtSecret: "test-jwt-secret",
    refreshJwtSecret: "test-refresh-jwt-secret",
    jwtExpiresIn: "15m",
    refreshExpiresIn: "30d",
    issuerName: "Test MFA",
    webOrigin: "http://localhost:5173",
    isDev: true,
    allowDevStubs: true,
    hasChainConfig: false,
    get isStrictBlockchainMode() {
      return false;
    },
  },
}));

vi.mock("./modules/chain/client.js", () => ({
  chainClient: {
    get enabled() {
      return false;
    },
    waitForTx: vi.fn(async () => ({ blockNumber: 1, status: "success" })),
    commitmentRegistry: {
      verify: vi.fn(async () => null),
    },
    merkleRootRegistry: {
      verifyActiveRoot: vi.fn(async () => null),
    },
    auditTrail: {
      anchorEvent: vi.fn(async () => null),
    },
  },
}));

import request from "supertest";
import { createApp } from "./app.js";
import { chainClient } from "./modules/chain/client.js";

describe("Auth API", () => {
  let app: any;

  function passwordEnrollmentIt(name: string, test: () => Promise<void>) {
    it(name, test);
  }

  beforeEach(async () => {
    vi.restoreAllMocks();
    vi.clearAllMocks();
    const { prisma } = await import("./db/prisma.js");
    (prisma.session.findFirst as any).mockResolvedValue({
      id: "session-1",
      userId: "user-1",
      revokedAt: null,
      expiresAt: new Date(Date.now() + 60_000),
    });
    (prisma.mfaChallenge.updateMany as any).mockResolvedValue({ count: 1 });
    (prisma.factor.findMany as any).mockResolvedValue([]);
    (prisma.walletBinding.findUnique as any).mockResolvedValue({ status: "active" });
    app = createApp();
  });

  describe("POST /v1/auth/register", () => {
    it("creates a password-only account without setup credentials", async () => {
      const { prisma } = await import("./db/prisma.js");
      const user = {
        id: "user-1",
        email: "test@test.com",
        displayName: "Test User",
        roles: ["member"],
        createdAt: new Date("2026-01-01T00:00:00.000Z"),
        lastLoginAt: null,
        factors: [],
      };
      (prisma.user.findUnique as any).mockResolvedValue(null);
      (prisma.user.create as any).mockResolvedValue(user);

      const res = await request(app)
        .post("/v1/auth/register")
        .send({ email: user.email, password: "TestPass123!", displayName: user.displayName });

      expect(res.status).toBe(201);
      expect(res.body).toEqual({
        status: "registered",
        user: {
          id: user.id,
          email: user.email,
          displayName: user.displayName,
          roles: user.roles,
          mfaEnabled: false,
          createdAt: user.createdAt.toISOString(),
          lastLoginAt: null,
        },
      });
      expect(res.body.setupToken).toBeUndefined();
      expect(res.body.factors).toBeUndefined();
      expect(res.body.challengeId).toBeUndefined();
      expect(res.body.accessToken).toBeUndefined();
      expect(prisma.session.create).not.toHaveBeenCalled();
    });

    it("should return 422 for invalid email", async () => {
      const res = await request(app)
        .post("/v1/auth/register")
        .send({ email: "invalid", password: "TestPass123!", displayName: "Test" });
      expect(res.status).toBe(422);
    });

    it("should return 422 for weak password", async () => {
      const res = await request(app)
        .post("/v1/auth/register")
        .send({ email: "test@test.com", password: "weak", displayName: "Test" });
      expect(res.status).toBe(422);
    });

    it("should return 422 for missing displayName", async () => {
      const res = await request(app)
        .post("/v1/auth/register")
        .send({ email: "test@test.com", password: "TestPass123!" });
      expect(res.status).toBe(422);
    });
  });

  describe("POST /v1/auth/login", () => {
    it("should return 422 for missing password", async () => {
      const res = await request(app)
        .post("/v1/auth/login")
        .send({ email: "test@test.com" });
      expect(res.status).toBe(422);
    });

    it("should return 401 for non-existent user", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.user.findUnique as any).mockResolvedValue(null);

      const res = await request(app)
        .post("/v1/auth/login")
        .send({ email: " NonExistent@Test.COM ", password: "TestPass123!" });
      expect(res.status).toBe(401);
      expect(prisma.user.findUnique).toHaveBeenCalledWith({
        where: { email: "nonexistent@test.com" },
        include: {
          credentials: true,
          factors: { where: { status: "active" }, include: { walletBinding: true } },
        },
      });
    });

    it("should return 422 for oversized password payloads", async () => {
      const res = await request(app)
        .post("/v1/auth/login")
        .send({ email: "test@test.com", password: "A".repeat(129) });
      expect(res.status).toBe(422);
    });

    passwordEnrollmentIt("should keep a password-only session usable across login, me, refresh, and logout", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { hashPassword } = await import("./security.js");
      const passwordHash = await hashPassword("TestPass123!");
      const user = {
        id: "user-1",
        email: "test@test.com",
        displayName: "Test User",
        roles: ["member"],
        createdAt: new Date("2026-01-01T00:00:00.000Z"),
        lastLoginAt: null,
        credentials: [{ type: "password", passwordHash }],
        factors: [],
      };
      let firstSessionId = "";

      (prisma.user.findUnique as any)
        .mockResolvedValueOnce(user)
        .mockResolvedValueOnce({
          ...user,
          factors: [],
          sessions: [{ id: "session-2", revokedAt: null, createdAt: new Date() }],
        })
        // Refresh re-reads the user row for its email and roles.
        .mockResolvedValue(user);
      (prisma.user.update as any).mockResolvedValue({});
      (prisma.session.create as any).mockResolvedValue({});
      (prisma.factor.findMany as any).mockResolvedValue([]);
      (prisma.session.findFirst as any)
        .mockImplementation((args: any) => {
          const where = args.where;
          if ("factorsUsed" in where || "factorsRequired" in where || "user" in where) {
            return Promise.resolve(null);
          }
          return Promise.resolve({
            id: where.id ?? firstSessionId,
            userId: where.userId,
            revokedAt: null,
            expiresAt: new Date(Date.now() + 60_000),
            factorsUsed: 1,
            factorsRequired: 1,
          });
        });
      (prisma.session.updateMany as any)
        .mockResolvedValueOnce({ count: 1 })
        .mockResolvedValueOnce({ count: 1 })
        .mockResolvedValueOnce({ count: 0 });

      const loginRes = await request(app)
        .post("/v1/auth/login")
        .send({ email: "test@test.com", password: "TestPass123!" });

      expect(loginRes.status).toBe(200);
      expect(loginRes.body.status).toBe("authenticated");
      expect(loginRes.body.accessToken).toBeTypeOf("string");
      firstSessionId = (prisma.session.create as any).mock.calls[0][0].data.id;
      expect(firstSessionId).toBeTypeOf("string");
      expect((prisma.session.create as any).mock.calls[0][0].data.id).toBe(firstSessionId);
      expect((prisma.session.create as any).mock.calls[0][0].data).toMatchObject({
        factorsUsed: 1,
        factorsRequired: 1,
      });
      const loginCookie = loginRes.headers["set-cookie"]?.[0];
      expect(loginCookie).toContain("refreshToken=");

      const meRes = await request(app)
        .get("/v1/auth/me")
        .set("Authorization", `Bearer ${loginRes.body.accessToken}`);

      expect(meRes.status).toBe(200);
      expect(meRes.body.user.email).toBe("test@test.com");
      expect(meRes.body.activeSessions).toBe(1);

      const factorsRes = await request(app)
        .get("/v1/factors")
        .set("Authorization", `Bearer ${loginRes.body.accessToken}`);

      expect(factorsRes.status).toBe(200);
      expect(factorsRes.body.factors).toEqual([]);

      const refreshRes = await request(app)
        .post("/v1/auth/refresh")
        .set("Cookie", [loginCookie!.split(";")[0]])
        .send({});

      expect(refreshRes.status).toBe(200);
      expect(refreshRes.body.accessToken).toBeTypeOf("string");
      expect((prisma.session.create as any).mock.calls[1][0].data).toMatchObject({
        factorsUsed: 1,
        factorsRequired: 1,
      });
      const rotatedCookie = refreshRes.headers["set-cookie"]?.[0];
      expect(rotatedCookie).toContain("refreshToken=");

      const logoutRes = await request(app)
        .post("/v1/auth/logout")
        .set("Authorization", `Bearer ${refreshRes.body.accessToken}`)
        .send({});

      expect(logoutRes.status).toBe(200);
      expect(logoutRes.headers["set-cookie"]?.[0]).toContain("Max-Age=0");
      expect((prisma.session.updateMany as any).mock.calls[1][0].where).toMatchObject({
        id: expect.any(String),
        userId: user.id,
        revokedAt: null,
      });

      const refreshAfterLogoutRes = await request(app)
        .post("/v1/auth/refresh")
        .set("Cookie", [rotatedCookie!.split(";")[0]])
        .send({});

      expect(refreshAfterLogoutRes.status).toBe(401);
      for (const [{ where }] of (prisma.session.findFirst as any).mock.calls) {
        expect(where.factorsUsed).toBeUndefined();
        expect(where.factorsRequired).toBeUndefined();
        expect(where.user).toBeUndefined();
      }
    });

    it("does not report a retired legacy TOTP factor as enabled MFA", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { hashPassword } = await import("./security.js");
      const passwordHash = await hashPassword("TestPass123!");
      const user = {
        id: "user-1",
        email: "test@test.com",
        displayName: "Test User",
        roles: ["member"],
        createdAt: new Date("2026-01-01T00:00:00.000Z"),
        lastLoginAt: null,
        credentials: [{ type: "password", passwordHash }],
        factors: [{ id: "legacy-totp", type: "totp", status: "active" }],
      };
      (prisma.user.findUnique as any).mockResolvedValue(user);
      (prisma.user.update as any).mockResolvedValue({});
      (prisma.session.create as any).mockResolvedValue({});

      const response = await request(app)
        .post("/v1/auth/login")
        .send({ email: user.email, password: "TestPass123!" });

      expect(response.status).toBe(200);
      expect(response.body.status).toBe("authenticated");
      expect(response.body.user.mfaEnabled).toBe(false);
    });
  });

  describe("POST /v1/auth/refresh", () => {
    it("should return 401 without refresh cookie or body token", async () => {
      const res = await request(app)
        .post("/v1/auth/refresh")
        .send({});
      expect(res.status).toBe(401);
    });

    it("should reject blank refresh token payload", async () => {
      const res = await request(app)
        .post("/v1/auth/refresh")
        .send({ refreshToken: "   " });
      expect(res.status).toBe(422);
    });

    it("should rotate refresh cookie without exposing refreshToken in JSON", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { signRefreshToken } = await import("./security.js");
      const refreshToken = signRefreshToken({
        userId: "user-1",
        email: "test@test.com",
        roles: ["member"],
        sessionId: "session-1",
      });

      (prisma.session.updateMany as any).mockResolvedValue({ count: 1 });
      (prisma.session.create as any).mockResolvedValue({});
      (prisma.user.findUnique as any).mockResolvedValue({
        id: "user-1",
        email: "test@test.com",
        roles: ["member"],
      });

      const res = await request(app)
        .post("/v1/auth/refresh")
        .set("Cookie", [`refreshToken=${encodeURIComponent(refreshToken)}`])
        .send({});

      expect(res.status).toBe(200);
      expect(res.body.accessToken).toBeTypeOf("string");
      expect(res.body.refreshToken).toBeUndefined();
      expect(res.headers["set-cookie"]?.[0]).toContain("HttpOnly");
      expect(prisma.session.updateMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({
            userId: "user-1",
            revokedAt: null,
          }),
        })
      );
    });

    it("mints the rotated token from the user row, not the presented token's claims", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { signRefreshToken, verifyAccessToken } = await import("./security.js");
      // A refresh token issued while this account was still an admin.
      const refreshToken = signRefreshToken({
        userId: "user-1",
        email: "old@test.com",
        roles: ["admin"],
        sessionId: "session-1",
      });

      (prisma.session.updateMany as any).mockResolvedValue({ count: 1 });
      (prisma.session.create as any).mockResolvedValue({});
      (prisma.user.findUnique as any).mockResolvedValue({
        id: "user-1",
        email: "current@test.com",
        roles: ["member"],
      });

      const res = await request(app)
        .post("/v1/auth/refresh")
        .send({ refreshToken });

      expect(res.status).toBe(200);
      const claims = verifyAccessToken(res.body.accessToken);
      expect(claims.roles).toEqual(["member"]);
      expect(claims.email).toBe("current@test.com");
      expect(prisma.user.findUnique).toHaveBeenCalledWith({
        where: { id: "user-1" },
      });
    });

    it("refuses to rotate a session whose user row is gone", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { signRefreshToken } = await import("./security.js");
      const refreshToken = signRefreshToken({
        userId: "user-1",
        email: "test@test.com",
        roles: ["member"],
        sessionId: "session-1",
      });

      (prisma.session.updateMany as any).mockResolvedValue({ count: 1 });
      (prisma.session.create as any).mockResolvedValue({});
      (prisma.user.findUnique as any).mockResolvedValue(null);

      const res = await request(app)
        .post("/v1/auth/refresh")
        .send({ refreshToken });

      expect(res.status).toBe(401);
      expect(prisma.session.create).not.toHaveBeenCalled();
    });

    it("sends the scoped cookie to logout, revokes its session, and clears it", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { signRefreshToken } = await import("./security.js");
      const browser = request.agent(app);
      const refreshToken = signRefreshToken({
        userId: "user-1",
        email: "test@test.com",
        roles: ["member"],
        sessionId: "source-session",
      });
      (prisma.session.findFirst as any)
        .mockResolvedValueOnce({ id: "source-session", factorsUsed: 2, factorsRequired: 2 })
        .mockImplementationOnce((args: any) => Promise.resolve({
          id: args.where.id,
          userId: args.where.userId,
          revokedAt: null,
          expiresAt: new Date(Date.now() + 60_000),
        }));
      (prisma.session.updateMany as any).mockResolvedValue({ count: 1 });
      (prisma.session.create as any).mockResolvedValue({});
      (prisma.user.findUnique as any).mockResolvedValue({
        id: "user-1",
        email: "test@test.com",
        roles: ["member"],
      });

      const rotated = await browser.post("/v1/auth/refresh").send({ refreshToken });
      expect(rotated.status).toBe(200);
      expect(rotated.headers["set-cookie"]?.[0]).toContain("Path=/v1/auth");

      const logout = await browser.post("/v1/auth/logout")
        .set("Authorization", `Bearer ${rotated.body.accessToken}`)
        .send({});
      expect(logout.status).toBe(200);
      expect(logout.headers["set-cookie"]?.[0]).toContain("Path=/v1/auth");
      expect(logout.headers["set-cookie"]?.[0]).toContain("Max-Age=0");
      expect((prisma.session.updateMany as any).mock.calls[1][0].where).toMatchObject({
        userId: "user-1",
        tokenHash: expect.any(String),
        revokedAt: null,
      });

      expect((await browser.post("/v1/auth/refresh").send({})).status).toBe(401);
    });
  });

  describe("POST /v1/auth/challenge/verify", () => {
    it("returns 404 without registering a generic factor verifier", async () => {
      const response = await request(app).post("/v1/auth/challenge/verify").send({});
      expect(response.status).toBe(404);
    });
  });

  describe("removed recovery endpoints", () => {
    it("returns 404 for legacy recovery start and rebind requests", async () => {
      const [start, rebind] = await Promise.all([
        request(app)
          .post("/v1/auth/recovery/start")
          .send({ email: "test@test.com", password: "TestPass123!", recoveryCode: "ABCD1234" }),
        request(app)
          .post("/v1/auth/recovery/rebind")
          .set("Authorization", "Bearer legacy-recovery-token")
          .send({ walletAddress: "0x0000000000000000000000000000000000000001" }),
      ]);

      expect(start.status).toBe(404);
      expect(rebind.status).toBe(404);
    });
  });

  describe("GET /v1/auth/me", () => {
    it("should return 401 without auth token", async () => {
      const res = await request(app).get("/v1/auth/me");
      expect(res.status).toBe(401);
    });

    it("rejects an active session that has not met its required assurance", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { signAccessToken } = await import("./security.js");
      const accessToken = signAccessToken({
        userId: "user-1",
        email: "test@test.com",
        roles: ["member"],
        sessionId: "session-1",
      });
      (prisma.session.findFirst as any).mockResolvedValue({
        id: "session-1",
        userId: "user-1",
        revokedAt: null,
        expiresAt: new Date(Date.now() + 60_000),
        factorsUsed: 1,
        factorsRequired: 2,
      });
      (prisma.user.findUnique as any).mockResolvedValue({
        id: "user-1",
        email: "test@test.com",
        displayName: "Test User",
        roles: ["member"],
        createdAt: new Date(),
        lastLoginAt: null,
        factors: [],
        sessions: [],
      });

      const res = await request(app)
        .get("/v1/auth/me")
        .set("Authorization", `Bearer ${accessToken}`);

      expect(res.status).toBe(401);
    });

    it("accepts an active session that has met two required factors", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { signAccessToken } = await import("./security.js");
      const accessToken = signAccessToken({
        userId: "user-1",
        email: "test@test.com",
        roles: ["member"],
        sessionId: "session-1",
      });
      (prisma.session.findFirst as any).mockResolvedValue({
        id: "session-1",
        userId: "user-1",
        revokedAt: null,
        expiresAt: new Date(Date.now() + 60_000),
        factorsUsed: 2,
        factorsRequired: 2,
      });
      (prisma.user.findUnique as any).mockResolvedValue({
        id: "user-1",
        email: "test@test.com",
        displayName: "Test User",
        roles: ["member"],
        createdAt: new Date(),
        lastLoginAt: null,
        factors: [],
        sessions: [],
      });

      const res = await request(app)
        .get("/v1/auth/me")
        .set("Authorization", `Bearer ${accessToken}`);

      expect(res.status).toBe(200);
    });
  });
});
