import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./db/prisma.js", () => ({
  prisma: {
    $transaction: vi.fn(async (callback: any) => callback()),
    user: { findUnique: vi.fn(), create: vi.fn(), update: vi.fn() },
    credential: { findFirst: vi.fn() },
    factor: { findUnique: vi.fn(), findFirst: vi.fn(), findMany: vi.fn(), create: vi.fn(), update: vi.fn(), updateMany: vi.fn(), upsert: vi.fn() },
    session: { create: vi.fn(), findFirst: vi.fn(), updateMany: vi.fn() },
    mfaChallenge: { create: vi.fn(), findUnique: vi.fn(), updateMany: vi.fn() },
    authEvent: { create: vi.fn(), update: vi.fn(), findMany: vi.fn(), findUnique: vi.fn(), count: vi.fn(), groupBy: vi.fn() },
    auditAnchor: { upsert: vi.fn() },
    contractState: { findMany: vi.fn() },
    merkleTreeCache: { upsert: vi.fn() },
    walletBinding: { findUnique: vi.fn(), findMany: vi.fn(), create: vi.fn(), update: vi.fn(), updateMany: vi.fn(), upsert: vi.fn() },
    walletCredentialBundle: { upsert: vi.fn(), deleteMany: vi.fn() },
    recoveryCode: { createMany: vi.fn(), findMany: vi.fn(), updateMany: vi.fn(), deleteMany: vi.fn() },
  },
}));

vi.mock("./config.js", () => ({
  config: {
    appEncryptionKey: "test-key-32-bytes-long-for-testing!",
    jwtSecret: "test-jwt-secret",
    refreshJwtSecret: "test-refresh-secret",
    jwtExpiresIn: "15m",
    refreshExpiresIn: "30d",
    issuerName: "Test MFA",
    webOrigin: "http://localhost:5173",
    chainId: 300,
    isDev: true,
    hasChainConfig: false,
    get allowDevStubs() { return true; },
    get isStrictBlockchainMode() { return false; },
    get isRealZkPassProofMode() { return false; },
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
import { hashPassword } from "./security.js";

const baseUser = {
  id: "user-1",
  email: "user@example.com",
  displayName: "User",
  roles: ["member"],
  createdAt: new Date("2026-01-01T00:00:00.000Z"),
  lastLoginAt: null,
};

describe("independent ZK authentication policy", () => {
  let app: ReturnType<typeof createApp>;

  beforeEach(() => {
    vi.clearAllMocks();
    (prisma.authEvent.create as any).mockResolvedValue({ id: "event-1" });
    (prisma.authEvent.update as any).mockResolvedValue({});
    (prisma.auditAnchor.upsert as any).mockResolvedValue({});
    (prisma.user.update as any).mockResolvedValue({});
    (prisma.session.create as any).mockResolvedValue({});
    app = createApp();
  });

  it("registers a password-only account without forcing wallet setup", async () => {
    (prisma.user.findUnique as any).mockResolvedValue(null);
    (prisma.user.create as any).mockResolvedValue({ ...baseUser, factors: [] });

    const response = await request(app).post("/v1/auth/register").send({
      email: baseUser.email,
      password: "SecurePass123",
      displayName: baseUser.displayName,
    });

    expect(response.status).toBe(201);
    expect(response.body.status).toBe("registered");
    expect(response.body.setupToken).toBeUndefined();
    expect(prisma.session.create).not.toHaveBeenCalled();
  });

  it("keeps password-only login authenticated with a 1/1 session", async () => {
    const passwordHash = await hashPassword("SecurePass123");
    (prisma.user.findUnique as any).mockResolvedValue({
      ...baseUser,
      credentials: [{ type: "password", passwordHash }],
      factors: [],
    });

    const response = await request(app).post("/v1/auth/login").send({
      email: baseUser.email,
      password: "SecurePass123",
    });

    expect(response.status).toBe(200);
    expect(response.body.status).toBe("authenticated");
    expect(response.headers["set-cookie"]?.[0]).toContain("refreshToken=");
    expect((prisma.session.create as any).mock.calls[0][0].data).toMatchObject({
      factorsUsed: 1,
      factorsRequired: 1,
    });
  });

  it("returns every active ZK factor for password-login selection", async () => {
    const passwordHash = await hashPassword("SecurePass123");
    const binding = { id: "binding-1", userId: baseUser.id, chainId: 300, status: "active" };
    const factors = [
      { id: "zkp", userId: baseUser.id, type: "zk_passwordless", status: "active", label: null, walletBindingId: binding.id, walletBinding: binding, confirmedAt: null, createdAt: new Date() },
      { id: "zka", userId: baseUser.id, type: "zk_totp", status: "active", label: null, walletBindingId: binding.id, walletBinding: binding, confirmedAt: null, createdAt: new Date() },
    ];
    (prisma.user.findUnique as any).mockResolvedValue({
      ...baseUser,
      credentials: [{ type: "password", passwordHash }],
      factors,
    });
    (prisma.mfaChallenge.create as any).mockResolvedValue({ id: "challenge-1", expiresAt: new Date(Date.now() + 60_000) });

    const response = await request(app).post("/v1/auth/login").send({
      email: baseUser.email,
      password: "SecurePass123",
    });

    expect(response.status).toBe(200);
    expect(response.body).toMatchObject({ status: "requires_mfa", factors: [{ id: "zkp" }, { id: "zka" }] });
    expect(prisma.session.create).not.toHaveBeenCalled();
  });

  it("offers only ZK factors bound to the user on the configured chain", async () => {
    const passwordHash = await hashPassword("SecurePass123");
    const activeBinding = {
      id: "binding-current",
      userId: baseUser.id,
      chainId: 300,
      status: "active",
    };
    (prisma.user.findUnique as any).mockResolvedValue({
      ...baseUser,
      credentials: [{ type: "password", passwordHash }],
      factors: [
        { id: "current", userId: baseUser.id, type: "zk_passwordless", status: "active", label: null, walletBindingId: activeBinding.id, walletBinding: activeBinding, confirmedAt: null, createdAt: new Date() },
        { id: "unbound", userId: baseUser.id, type: "zk_totp", status: "active", label: null, walletBindingId: null, walletBinding: null, confirmedAt: null, createdAt: new Date() },
        { id: "wrong-chain", userId: baseUser.id, type: "zk_passwordless", status: "active", label: null, walletBindingId: "binding-old", walletBinding: { ...activeBinding, id: "binding-old", chainId: 84532 }, confirmedAt: null, createdAt: new Date() },
        { id: "wrong-owner", userId: baseUser.id, type: "zk_totp", status: "active", label: null, walletBindingId: "binding-other", walletBinding: { ...activeBinding, id: "binding-other", userId: "user-2" }, confirmedAt: null, createdAt: new Date() },
      ],
    });
    (prisma.mfaChallenge.create as any).mockResolvedValue({ id: "challenge-1", expiresAt: new Date(Date.now() + 60_000) });

    const response = await request(app).post("/v1/auth/login").send({
      email: baseUser.email,
      password: "SecurePass123",
    });

    expect(response.status).toBe(200);
    expect(response.body).toMatchObject({ status: "requires_mfa", factors: [{ id: "current" }] });
    expect(response.body.factors).toHaveLength(1);
  });
});
