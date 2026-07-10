import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./db/prisma.js", () => ({
  prisma: {
    user: { findUnique: vi.fn(), create: vi.fn(), update: vi.fn() },
    walletBinding: { findUnique: vi.fn() },
    factor: { findUnique: vi.fn(), findFirst: vi.fn(), findMany: vi.fn(), update: vi.fn() },
    session: { create: vi.fn(), findFirst: vi.fn(), updateMany: vi.fn() },
    mfaChallenge: { create: vi.fn(), findUnique: vi.fn(), update: vi.fn(), updateMany: vi.fn() },
    authEvent: { create: vi.fn(), findMany: vi.fn(), findUnique: vi.fn(), count: vi.fn(), groupBy: vi.fn() },
    auditAnchor: { create: vi.fn(), upsert: vi.fn() },
    contractState: { findMany: vi.fn() },
    recoveryCode: { findMany: vi.fn(), update: vi.fn(), createMany: vi.fn() },
    walletCredentialBundle: { deleteMany: vi.fn() },
  },
}));

vi.mock("./config.js", () => ({
  config: {
    appEncryptionKey: "test-key-32-bytes-long-for-testing!",
    jwtSecret: "test-jwt-secret",
    jwtExpiresIn: "15m",
    refreshExpiresIn: "30d",
    issuerName: "Test MFA",
    webOrigin: "http://localhost:5173",
    chainId: 300,
    isDev: true,
    allowDevStubs: true,
    hasChainConfig: false,
    commitmentRegistryAddress: undefined,
    merkleRootRegistryAddress: undefined,
    get isStrictBlockchainMode() { return false; },
    get isRealZkPassProofMode() { return true; },
  },
}));

vi.mock("./modules/chain/client.js", () => ({
  chainClient: {
    get enabled() { return false; },
    commitmentRegistry: { verify: vi.fn(async () => null), revoke: vi.fn() },
    merkleRootRegistry: { verifyActiveRoot: vi.fn(async () => null), revokeRoot: vi.fn() },
    auditTrail: { anchorEvent: vi.fn(async () => null) },
  },
}));

import request from "supertest";
import { createApp } from "./app.js";
import { prisma } from "./db/prisma.js";
import { hashPassword, signAccessToken } from "./security.js";
import { getStore } from "./store.js";
import { verifyWalletEnrollmentToken, walletEnrollmentStoreKey } from "./wallet-tokens.js";

const baseUser = {
  id: "user-1",
  email: "user@example.com",
  displayName: "User",
  roles: ["member"],
  createdAt: new Date("2026-01-01T00:00:00.000Z"),
  lastLoginAt: null,
  factors: [],
};

describe("wallet-MFA-only authentication policy", () => {
  const app = createApp();

  beforeEach(() => {
    vi.clearAllMocks();
    (prisma.factor.findMany as any).mockResolvedValue([]);
  });

  it.each([
    [{ email: "invalid", password: "SecurePass123", displayName: "User" }],
    [{ email: "user@example.com", password: "weak", displayName: "User" }],
    [{ email: "user@example.com", password: "SecurePass123" }],
  ])("rejects invalid registration payload %#", async (body) => {
    expect((await request(app).post("/v1/auth/register").send(body)).status).toBe(422);
  });

  it("registers without server TOTP or app session and returns a marker-backed enrollment token", async () => {
    (prisma.user.findUnique as any).mockResolvedValue(null);
    (prisma.user.create as any).mockResolvedValue(baseUser);
    (prisma.authEvent.create as any).mockResolvedValue({});

    const response = await request(app).post("/v1/auth/register").send({
      email: "user@example.com",
      password: "SecurePass123",
      displayName: "User",
    });

    expect(response.status).toBe(201);
    expect(response.body.status).toBe("requires_wallet_enrollment");
    expect(response.body.accessToken).toBeUndefined();
    expect(response.body.totpEnrollment).toBeUndefined();
    expect(response.headers["set-cookie"]).toBeUndefined();
    expect(prisma.session.create).not.toHaveBeenCalled();
    const createData = (prisma.user.create as any).mock.calls[0][0].data;
    expect(createData.factors).toBeUndefined();
    expect(createData.recoveryCodes).toBeUndefined();
    const payload = verifyWalletEnrollmentToken(response.body.setupToken);
    expect(payload.userId).toBe(baseUser.id);
    expect(await getStore().get(walletEnrollmentStoreKey(payload.jti))).not.toBeNull();
  });

  it("never authenticates password-only users and returns enrollment scope", async () => {
    const passwordHash = await hashPassword("SecurePass123");
    (prisma.user.findUnique as any).mockResolvedValue({
      ...baseUser,
      credentials: [{ type: "password", passwordHash }],
    });
    (prisma.walletBinding.findUnique as any).mockResolvedValue(null);

    const response = await request(app).post("/v1/auth/login").send({
      email: baseUser.email,
      password: "SecurePass123",
    });

    expect(response.status).toBe(200);
    expect(response.body.status).toBe("requires_wallet_enrollment");
    expect(response.body.accessToken).toBeUndefined();
    expect(response.headers["set-cookie"]).toBeUndefined();
    expect(prisma.session.create).not.toHaveBeenCalled();
    expect(verifyWalletEnrollmentToken(response.body.setupToken).userId).toBe(baseUser.id);
  });

  it.each(["pending", "recovery_pending", "revoked"])(
    "requires recovery instead of issuing a competing setup grant for a %s binding",
    async (status) => {
      const passwordHash = await hashPassword("SecurePass123");
      (prisma.user.findUnique as any).mockResolvedValue({
        ...baseUser,
        credentials: [{ type: "password", passwordHash }],
      });
      (prisma.walletBinding.findUnique as any).mockResolvedValue({ id: "binding-1", status, factors: [] });

      const response = await request(app).post("/v1/auth/login").send({
        email: baseUser.email,
        password: "SecurePass123",
      });

      expect(response.status).toBe(409);
      expect(response.body.error).toMatch(/recovery/i);
      expect(response.body.setupToken).toBeUndefined();
    }
  );

  it("requires recovery when factor history exists without a current binding", async () => {
    const passwordHash = await hashPassword("SecurePass123");
    (prisma.user.findUnique as any).mockResolvedValue({
      ...baseUser,
      credentials: [{ type: "password", passwordHash }],
    });
    (prisma.walletBinding.findUnique as any).mockResolvedValue(null);
    (prisma.factor.findMany as any).mockResolvedValue([{ id: "legacy", status: "revoked" }]);

    const response = await request(app).post("/v1/auth/login").send({
      email: baseUser.email,
      password: "SecurePass123",
    });

    expect(response.status).toBe(409);
    expect(response.body.error).toMatch(/recovery/i);
    expect(response.body.setupToken).toBeUndefined();
  });

  it("rejects refresh tokens backed by a legacy single-factor session", async () => {
    const { signRefreshToken } = await import("./security.js");
    const refreshToken = signRefreshToken({
      userId: baseUser.id,
      email: baseUser.email,
      roles: ["member"],
      sessionId: "legacy-session",
    });
    (prisma.session.findFirst as any).mockResolvedValue(null);
    (prisma.walletBinding.findUnique as any).mockResolvedValue({ status: "active" });

    const response = await request(app)
      .post("/v1/auth/refresh")
      .send({ refreshToken });

    expect(response.status).toBe(401);
    expect(prisma.session.updateMany).not.toHaveBeenCalled();
    expect(prisma.session.create).not.toHaveBeenCalled();
  });

  it("rotates a refresh token only from a two-proof wallet session", async () => {
    const { signRefreshToken } = await import("./security.js");
    const refreshToken = signRefreshToken({
      userId: baseUser.id,
      email: baseUser.email,
      roles: ["member"],
      sessionId: "wallet-session",
    });
    (prisma.session.findFirst as any).mockResolvedValue({
      id: "wallet-session",
      factorsUsed: 2,
      factorsRequired: 2,
    });
    (prisma.walletBinding.findUnique as any).mockResolvedValue({ status: "active" });
    (prisma.session.updateMany as any).mockResolvedValue({ count: 1 });
    (prisma.session.create as any).mockResolvedValue({});

    const response = await request(app)
      .post("/v1/auth/refresh")
      .send({ refreshToken });

    expect(response.status).toBe(200);
    expect(response.body.accessToken).toEqual(expect.any(String));
    expect(response.body.refreshToken).toBeUndefined();
    expect(response.headers["set-cookie"]?.[0]).toContain("HttpOnly");
    expect((prisma.session.create as any).mock.calls[0][0].data).toMatchObject({
      factorsUsed: 2,
      factorsRequired: 2,
    });
  });

  it("turns password login with an active binding into a wallet-context challenge", async () => {
    const passwordHash = await hashPassword("SecurePass123");
    (prisma.user.findUnique as any).mockResolvedValue({
      ...baseUser,
      credentials: [{ type: "password", passwordHash }],
    });
    const factors = [
      { id: "zkp", type: "zk_passwordless", status: "active", walletBindingId: "binding-1", label: null, confirmedAt: new Date(), createdAt: new Date() },
      { id: "zka", type: "zk_totp", status: "active", walletBindingId: "binding-1", label: null, confirmedAt: new Date(), createdAt: new Date() },
    ];
    (prisma.walletBinding.findUnique as any).mockResolvedValue({ id: "binding-1", status: "active", factors });
    (prisma.mfaChallenge.create as any).mockResolvedValue({
      id: "challenge-1",
      expiresAt: new Date(Date.now() + 60_000),
    });
    (prisma.authEvent.create as any).mockResolvedValue({});

    const response = await request(app).post("/v1/auth/login").set("User-Agent", "policy-test").send({
      email: baseUser.email,
      password: "SecurePass123",
    });

    expect(response.status).toBe(200);
    expect(response.body.status).toBe("requires_mfa");
    expect(response.body.factors).toHaveLength(2);
    expect(response.body.accessToken).toBeUndefined();
    expect(prisma.session.create).not.toHaveBeenCalled();
  });

  it.each([
    ["/v1/auth/challenge/verify", {}],
    ["/v1/factors/totp/enroll", {}],
    ["/v1/factors/totp/confirm", {}],
    ["/v1/factors/zkpass/enroll", {}],
    ["/v1/factors/zkauth/enroll", {}],
    ["/v1/zkpass/challenge", {}],
    ["/v1/zkpass/verify", {}],
    ["/v1/zkpass/stub-proof", {}],
    ["/v1/zkauth/challenge", {}],
    ["/v1/zkauth/verify", {}],
  ])("returns migration-required for legacy route %s", async (path, body) => {
    const response = await request(app).post(path).send(body);
    expect(response.status).toBe(410);
    expect(response.body.error).toMatch(/wallet|stub/i);
  });

  it("does not allow generic deletion of one wallet-bound factor", async () => {
    const token = signAccessToken({ userId: baseUser.id, email: baseUser.email, roles: ["member"], sessionId: "session-1" });
    (prisma.session.findFirst as any).mockResolvedValue({ id: "session-1", userId: baseUser.id, revokedAt: null, expiresAt: new Date(Date.now() + 60_000) });
    (prisma.factor.findUnique as any).mockResolvedValue({ id: "factor-1", userId: baseUser.id, type: "zk_totp", walletBindingId: "binding-1" });

    const response = await request(app).delete("/v1/factors/factor-1").set("Authorization", `Bearer ${token}`);
    expect(response.status).toBe(409);
    expect(prisma.session.findFirst).toHaveBeenCalledWith(expect.objectContaining({
      where: expect.objectContaining({
        user: { walletBinding: { is: { status: "active" } } },
      }),
    }));
    expect(prisma.factor.update).not.toHaveBeenCalled();
  });
});
