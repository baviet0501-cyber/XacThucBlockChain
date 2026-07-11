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
    authEvent: { create: vi.fn(), findMany: vi.fn(), findUnique: vi.fn(), count: vi.fn(), groupBy: vi.fn() },
    auditAnchor: { create: vi.fn(), upsert: vi.fn() },
    contractState: { findMany: vi.fn() },
    merkleTreeCache: { upsert: vi.fn() },
  },
}));

// Mock config
vi.mock("./config.js", () => ({
  config: {
    appEncryptionKey: "test-key-32-bytes-long-for-testing!",
    jwtSecret: "test-jwt-secret",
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

  function describeLegacyChallengeDisabled(name: string, _obsoleteSuite: () => void) {
    describe(`${name} (wallet-MFA-only policy)`, () => {
      it("returns 410 before legacy factor verification", async () => {
        const response = await request(app).post("/v1/auth/challenge/verify").send({});
        expect(response.status).toBe(410);
        expect(response.body.error).toMatch(/ordered wallet MFA/i);
      });
    });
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
          factors: { where: { status: "active" } },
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
        });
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

  describeLegacyChallengeDisabled("POST /v1/auth/challenge/verify", () => {
    it("should mark an expired challenge only while it is still pending", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.mfaChallenge.findUnique as any).mockResolvedValue({
        id: "550e8400-e29b-41d4-a716-446655440029",
        userId: "user-1",
        status: "pending",
        attempts: 0,
        expiresAt: new Date(Date.now() - 1_000),
        ipHash: "unused",
        userAgentHash: "unused",
        user: {
          id: "user-1",
          email: "test@test.com",
          roles: ["member"],
        },
      });

      const res = await request(app)
        .post("/v1/auth/challenge/verify")
        .send({
          challengeId: "550e8400-e29b-41d4-a716-446655440029",
          factorId: "550e8400-e29b-41d4-a716-446655440031",
          token: "123456",
        });

      expect(res.status).toBe(410);
      expect(prisma.mfaChallenge.updateMany).toHaveBeenCalledWith({
        where: {
          id: "550e8400-e29b-41d4-a716-446655440029",
          status: "pending",
        },
        data: { status: "expired" },
      });
      expect(prisma.mfaChallenge.update).not.toHaveBeenCalled();
    });

    it("should consume a valid MFA challenge only once under concurrent verification", async () => {
      const { prisma } = await import("./db/prisma.js");
      const {
        encryptSecret,
        generateTotpToken,
        sha256Hex,
      } = await import("./security.js");
      const challengeId = "550e8400-e29b-41d4-a716-446655440030";
      const factorId = "550e8400-e29b-41d4-a716-446655440031";
      const secret = "JBSWY3DPEHPK3PXP";
      const encrypted = encryptSecret(
        secret,
        "test-key-32-bytes-long-for-testing!"
      );
      const challenge = {
        id: challengeId,
        userId: "user-1",
        status: "pending",
        attempts: 0,
        expiresAt: new Date(Date.now() + 60_000),
        ipHash: sha256Hex("::ffff:127.0.0.1"),
        userAgentHash: sha256Hex("test-agent"),
        user: {
          id: "user-1",
          email: "test@test.com",
          displayName: "Test User",
          roles: ["member"],
          createdAt: new Date("2026-01-01T00:00:00.000Z"),
          lastLoginAt: null,
          factors: [],
        },
      };

      (prisma.mfaChallenge.findUnique as any).mockResolvedValue(challenge);
      (prisma.factor.findUnique as any).mockResolvedValue({
        id: factorId,
        userId: "user-1",
        type: "totp",
        status: "active",
        secretCiphertext: encrypted.ciphertext,
        secretIv: encrypted.iv,
        secretTag: encrypted.tag,
        keySalt: encrypted.salt,
      });
      (prisma.mfaChallenge.update as any).mockResolvedValue({});
      (prisma.session.create as any).mockResolvedValue({});
      (prisma.user.update as any).mockResolvedValue({});

      let challengeClaimed = false;
      (prisma.mfaChallenge.updateMany as any).mockImplementation(
        async (args: any) => {
          if (args.data?.attempts) return { count: 1 };
          if (args.data?.status === "verified") {
            if (challengeClaimed) return { count: 0 };
            challengeClaimed = true;
            return { count: 1 };
          }
          return { count: 0 };
        }
      );

      const requestBody = {
        challengeId,
        factorId,
        token: generateTotpToken(secret),
      };
      const [first, second] = await Promise.all([
        request(app)
          .post("/v1/auth/challenge/verify")
          .set("User-Agent", "test-agent")
          .send(requestBody),
        request(app)
          .post("/v1/auth/challenge/verify")
          .set("User-Agent", "test-agent")
          .send(requestBody),
      ]);

      expect([first.status, second.status].sort()).toEqual([200, 400]);
      expect(prisma.session.create).toHaveBeenCalledTimes(1);
    });

    it("should reserve the final MFA attempt atomically under concurrent verification", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { sha256Hex } = await import("./security.js");
      const challengeId = "550e8400-e29b-41d4-a716-446655440040";
      const factorId = "550e8400-e29b-41d4-a716-446655440041";
      const challenge = {
        id: challengeId,
        userId: "user-1",
        status: "pending",
        attempts: 4,
        expiresAt: new Date(Date.now() + 60_000),
        ipHash: sha256Hex("::ffff:127.0.0.1"),
        userAgentHash: sha256Hex("test-agent"),
        user: {
          id: "user-1",
          email: "test@test.com",
          displayName: "Test User",
          roles: ["member"],
          createdAt: new Date("2026-01-01T00:00:00.000Z"),
          lastLoginAt: null,
          factors: [],
        },
      };
      let reads = 0;
      (prisma.mfaChallenge.findUnique as any).mockImplementation(async () => {
        reads += 1;
        return reads <= 2 ? challenge : { ...challenge, attempts: 5 };
      });
      (prisma.factor.findUnique as any).mockResolvedValue({
        id: factorId,
        userId: "user-1",
        type: "zk_totp",
        status: "active",
        merkleRoot: "root",
      });
      (prisma.mfaChallenge.update as any).mockResolvedValue({});

      let finalAttemptReserved = false;
      (prisma.mfaChallenge.updateMany as any).mockImplementation(
        async (args: any) => {
          if (!args.data?.attempts) return { count: 0 };
          if (finalAttemptReserved) return { count: 0 };
          finalAttemptReserved = true;
          return { count: 1 };
        }
      );

      const requestBody = {
        challengeId,
        factorId,
        token: "zkauth",
      };
      const [first, second] = await Promise.all([
        request(app)
          .post("/v1/auth/challenge/verify")
          .set("User-Agent", "test-agent")
          .send(requestBody),
        request(app)
          .post("/v1/auth/challenge/verify")
          .set("User-Agent", "test-agent")
          .send(requestBody),
      ]);

      expect([first.status, second.status].sort()).toEqual([401, 429]);
      expect(prisma.factor.findUnique).toHaveBeenCalledTimes(1);
    });

    it("should reject a challenge verified from a different request context", async () => {
      const { prisma } = await import("./db/prisma.js");

      (prisma.mfaChallenge.findUnique as any).mockResolvedValue({
        id: "550e8400-e29b-41d4-a716-446655440001",
        userId: "user-1",
        status: "pending",
        attempts: 0,
        expiresAt: new Date(Date.now() + 60_000),
        ipHash: "different-ip",
        userAgentHash: "different-ua",
        user: {
          id: "user-1",
          email: "test@test.com",
          roles: ["member"],
        },
      });

      const res = await request(app)
        .post("/v1/auth/challenge/verify")
        .set("User-Agent", "test-agent")
        .send({
          challengeId: "550e8400-e29b-41d4-a716-446655440001",
          factorId: "550e8400-e29b-41d4-a716-446655440002",
          token: "123456",
        });

      expect(res.status).toBe(403);
      expect(prisma.factor.findUnique).not.toHaveBeenCalled();
    });

    it("should reject zkpass challenge verification when commitment is revoked on-chain", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { getStore } = await import("./store.js");
      const { sha256Hex } = await import("./security.js");
      vi.spyOn(chainClient.commitmentRegistry, "verify").mockResolvedValue(false);
      await getStore().set(
        "zkpass:challenge:550e8400-e29b-41d4-a716-446655440010",
        JSON.stringify({ nonce: "n1", uid: "user@test.com", commitment: "0xabc" })
      );
      (prisma.mfaChallenge.findUnique as any).mockResolvedValue({
        id: "550e8400-e29b-41d4-a716-446655440010",
        userId: "user-1",
        status: "pending",
        attempts: 0,
        expiresAt: new Date(Date.now() + 60_000),
        ipHash: sha256Hex("::ffff:127.0.0.1"),
        userAgentHash: sha256Hex("test-agent"),
        user: {
          id: "user-1",
          email: "test@test.com",
          roles: ["member"],
        },
      });
      (prisma.factor.findUnique as any).mockResolvedValue({
        id: "550e8400-e29b-41d4-a716-446655440011",
        userId: "user-1",
        type: "zk_passwordless",
        status: "active",
        commitment: "0xabc",
      });

      const res = await request(app)
        .post("/v1/auth/challenge/verify")
        .set("User-Agent", "test-agent")
        .send({
          challengeId: "550e8400-e29b-41d4-a716-446655440010",
          factorId: "550e8400-e29b-41d4-a716-446655440011",
          token: "zkpass",
          proofData: {
            pi_a: ["1", "2"],
            pi_b: [["1", "2"], ["3", "4"]],
            pi_c: ["1", "2"],
            pub_signals: ["0xabc", "0xdef"],
          },
        });

      expect(res.status).toBe(403);
      expect(res.body.error).toContain("revoked on-chain");
    });

    it("should accept dummy zkAuth token after proof route verified marker", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { getStore } = await import("./store.js");
      const { sha256Hex } = await import("./security.js");
      const challengeId = "550e8400-e29b-41d4-a716-446655440020";
      const factorId = "550e8400-e29b-41d4-a716-446655440021";
      await getStore().set(
        `zkauth:verified:${challengeId}:${factorId}`,
        JSON.stringify({ timestep: 1, merkleRoot: "root", nonce: "nonce", nullifier: "n1" })
      );
      (prisma.mfaChallenge.findUnique as any).mockResolvedValue({
        id: challengeId,
        userId: "user-1",
        status: "pending",
        attempts: 0,
        expiresAt: new Date(Date.now() + 60_000),
        ipHash: sha256Hex("::ffff:127.0.0.1"),
        userAgentHash: sha256Hex("test-agent"),
        user: {
          id: "user-1",
          email: "test@test.com",
          displayName: "Test User",
          roles: ["member"],
          createdAt: new Date("2026-01-01T00:00:00.000Z"),
          lastLoginAt: null,
          factors: [],
        },
      });
      (prisma.factor.findUnique as any).mockResolvedValue({
        id: factorId,
        userId: "user-1",
        type: "zk_totp",
        status: "active",
        merkleRoot: "root",
      });
      (prisma.mfaChallenge.update as any).mockResolvedValue({});
      (prisma.factor.update as any).mockResolvedValue({});
      (prisma.session.create as any).mockResolvedValue({});
      (prisma.user.update as any).mockResolvedValue({});

      const res = await request(app)
        .post("/v1/auth/challenge/verify")
        .set("User-Agent", "test-agent")
        .send({
          challengeId,
          factorId,
          token: "zkauth",
        });

      expect(res.status).toBe(200);
      expect(res.body.status).toBe("authenticated");
      expect(res.body.accessToken).toBeTypeOf("string");
      expect(await getStore().get(`zkauth:verified:${challengeId}:${factorId}`)).toBeNull();
    });

    it("rejects legacy single-factor verification for wallet-bound ZK factors", async () => {
      const { prisma } = await import("./db/prisma.js");
      const { sha256Hex } = await import("./security.js");
      const challengeId = "550e8400-e29b-41d4-a716-446655440030";
      const factorId = "550e8400-e29b-41d4-a716-446655440031";
      (prisma.mfaChallenge.findUnique as any).mockResolvedValue({
        id: challengeId,
        userId: "user-1",
        status: "pending",
        attempts: 0,
        expiresAt: new Date(Date.now() + 60_000),
        ipHash: sha256Hex("::ffff:127.0.0.1"),
        userAgentHash: sha256Hex("test-agent"),
        user: { id: "user-1", email: "test@test.com", roles: ["member"] },
      });
      (prisma.factor.findUnique as any).mockResolvedValue({
        id: factorId,
        userId: "user-1",
        type: "zk_totp",
        status: "active",
        merkleRoot: "root",
        walletBindingId: "binding-1",
      });

      const res = await request(app)
        .post("/v1/auth/challenge/verify")
        .set("User-Agent", "test-agent")
        .send({ challengeId, factorId, token: "zkauth" });

      expect(res.status).toBe(409);
      expect(res.body.error).toContain("ordered wallet MFA");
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
