import { beforeEach, describe, expect, it, vi } from "vitest";

const chainMode = vi.hoisted(() => ({ enabled: false, strict: false, realProofs: false, chainId: 300 }));

vi.mock("./db/prisma.js", () => ({
  prisma: {
    user: { findUnique: vi.fn(), create: vi.fn(), update: vi.fn() },
    credential: { findFirst: vi.fn() },
    factor: { findUnique: vi.fn(), findFirst: vi.fn(), findMany: vi.fn(), create: vi.fn(), update: vi.fn(), updateMany: vi.fn() },
    session: { create: vi.fn(), findFirst: vi.fn(), updateMany: vi.fn() },
    mfaChallenge: { create: vi.fn(), findUnique: vi.fn(), updateMany: vi.fn() },
    authEvent: { create: vi.fn(), update: vi.fn(), findMany: vi.fn(), findUnique: vi.fn(), count: vi.fn(), groupBy: vi.fn() },
    auditAnchor: { upsert: vi.fn() },
    contractState: { findMany: vi.fn() },
    merkleTreeCache: { upsert: vi.fn() },
    walletBinding: { findUnique: vi.fn(), create: vi.fn(), findMany: vi.fn(), update: vi.fn(), updateMany: vi.fn() },
    walletCredentialBundle: { upsert: vi.fn(), deleteMany: vi.fn() },
    recoveryCode: { createMany: vi.fn(), findMany: vi.fn(), updateMany: vi.fn(), deleteMany: vi.fn() },
    $transaction: vi.fn(async (callback: any) => callback()),
  },
}));

vi.mock("./config.js", () => ({
  config: {
    appEncryptionKey: "test-key-32-bytes-long-for-testing!",
    jwtSecret: "factor-test-secret",
    refreshJwtSecret: "factor-refresh-secret",
    jwtExpiresIn: "15m",
    refreshExpiresIn: "30d",
    issuerName: "Test MFA",
    webOrigin: "http://localhost:5173",
    get chainId() { return chainMode.chainId; },
    isDev: true,
    hasChainConfig: false,
    get allowDevStubs() { return true; },
    get isStrictBlockchainMode() { return chainMode.strict; },
    get isRealZkPassProofMode() { return chainMode.realProofs; },
  },
}));

vi.mock("./zkp/passwordless.js", async (importOriginal) => ({
  ...(await importOriginal()),
  hasVerificationKey: vi.fn(() => true),
  isDecimalFieldElement: vi.fn(() => true),
}));

vi.mock("./modules/chain/client.js", () => ({
  chainClient: {
    get enabled() { return chainMode.enabled; },
    commitmentRegistry: { verify: vi.fn(async () => null), revoke: vi.fn() },
    merkleRootRegistry: { verifyActiveRoot: vi.fn(async () => null), revokeRoot: vi.fn() },
    auditTrail: { anchorEvent: vi.fn(async () => null) },
    waitForTx: vi.fn(),
    registryAddresses: {
      commitment: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      merkleRoot: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    },
  },
}));

import request from "supertest";
import { createApp } from "./app.js";
import { prisma } from "./db/prisma.js";
import { getStore } from "./store.js";
import { sha256Hex, signAccessToken } from "./security.js";
import { mintWalletProof, verifyWalletProof, walletProofStoreKey } from "./wallet-tokens.js";
import { chainClient } from "./modules/chain/client.js";

const address = "0x1111111111111111111111111111111111111111";
const otherAddress = "0x2222222222222222222222222222222222222222";
const userAgent = "factor-test-agent";
const accessToken = signAccessToken({
  userId: "user-1",
  email: "user@example.com",
  roles: ["member"],
  sessionId: "session-1",
});

describe("independent wallet-scoped ZK factors", () => {
  let app: ReturnType<typeof createApp>;
  let binding: any;

  beforeEach(() => {
    vi.clearAllMocks();
    chainMode.enabled = false;
    chainMode.strict = false;
    chainMode.realProofs = false;
    chainMode.chainId = 300;
    binding = null;
    (prisma.session.findFirst as any).mockResolvedValue({
      id: "session-1",
      userId: "user-1",
      factorsUsed: 1,
      factorsRequired: 1,
      revokedAt: null,
      expiresAt: new Date(Date.now() + 60_000),
    });
    (prisma.factor.findFirst as any).mockResolvedValue(null);
    (prisma.factor.create as any).mockImplementation(async ({ data }: any) => ({ id: `factor-${data.type}`, ...data }));
    (prisma.factor.update as any).mockResolvedValue({});
    (prisma.walletBinding.findUnique as any).mockImplementation(async ({ where }: any) => {
      if (where.userId === "user-1") return binding;
      if (where.address) return binding?.address === where.address ? binding : null;
      return null;
    });
    (prisma.walletBinding.create as any).mockImplementation(async ({ data }: any) => {
      binding = { id: "binding-1", ...data };
      return binding;
    });
    (chainClient.commitmentRegistry.verify as any).mockResolvedValue(null);
    (chainClient.merkleRootRegistry.verifyActiveRoot as any).mockResolvedValue(null);
    app = createApp();
  });

  async function walletProof(purpose: "enroll" | "revoke", walletAddress = address) {
    const token = mintWalletProof({
      purpose,
      userId: "user-1",
      address: walletAddress,
      challengeId: "550e8400-e29b-41d4-a716-446655440000",
      ipHash: sha256Hex("::ffff:127.0.0.1"),
      userAgentHash: sha256Hex(userAgent),
    });
    const payload = verifyWalletProof(token, purpose);
    await getStore().set(walletProofStoreKey(payload.jti), "1", 60_000);
    return token;
  }

  it("creates the first wallet binding for ZKPass and requires it for zkAuth", async () => {
    const zkp = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        uid: "user@example.com",
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
      });
    expect(zkp.status).toBe(201);
    expect(binding).toMatchObject({ userId: "user-1", address, status: "active" });
    expect((prisma.factor.create as any).mock.calls[0][0].data.walletBindingId).toBe("binding-1");

    const zkauth = await request(app)
      .post("/v1/factors/zkauth/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        merkleRoot: "456",
        baseStep: Math.floor(Date.now() / 30_000),
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
      });
    expect(zkauth.status).toBe(201);
    expect(prisma.walletBinding.create).toHaveBeenCalledTimes(1);
    expect((prisma.factor.create as any).mock.calls[1][0].data.walletBindingId).toBe("binding-1");
  });

  it("persists the configured chain ID on a first wallet binding", async () => {
    chainMode.chainId = 84532;
    const response = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        uid: "user@example.com",
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
      });

    expect(response.status).toBe(201);
    expect(binding).toMatchObject({ chainId: 84532 });
  });

  it("rejects a later factor enrollment signed by another wallet", async () => {
    binding = { id: "binding-1", userId: "user-1", address, status: "active" };
    const response = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        uid: "user@example.com",
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll", otherAddress),
      });
    expect(response.status).toBe(409);
    expect(prisma.factor.create).not.toHaveBeenCalled();
  });

  it("requires a revoke-scoped wallet proof before revoking one factor", async () => {
    binding = { id: "binding-1", userId: "user-1", address, status: "active" };
    (prisma.factor.findUnique as any).mockResolvedValue({
      id: "factor-1",
      userId: "user-1",
      type: "zk_passwordless",
      status: "active",
      walletBindingId: "binding-1",
      commitment: "123",
    });

    const response = await request(app)
      .delete("/v1/factors/factor-1")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({ walletProofToken: await walletProof("revoke") });

    expect(response.status).toBe(200);
    expect(prisma.factor.update).toHaveBeenCalledWith(expect.objectContaining({
      where: { id: "factor-1" },
      data: expect.objectContaining({ status: "revoked" }),
    }));
  });

  it("publishes only enrollment metadata to authenticated users", async () => {
    const unauthenticated = await request(app).get("/v1/factors/enrollment/metadata");
    expect(unauthenticated.status).toBe(401);

    const simulated = await request(app)
      .get("/v1/factors/enrollment/metadata")
      .set("Authorization", `Bearer ${accessToken}`);
    expect(simulated.status).toBe(200);
    expect(simulated.body).toEqual({ chainId: 300, requiresClientTransactions: false });

    chainMode.enabled = true;
    chainMode.strict = true;
    const strict = await request(app)
      .get("/v1/factors/enrollment/metadata")
      .set("Authorization", `Bearer ${accessToken}`);
    expect(strict.status).toBe(200);
    expect(strict.body).toEqual({
      chainId: 300,
      requiresClientTransactions: true,
      commitmentRegistryAddress: chainClient.registryAddresses.commitment,
      merkleRootRegistryAddress: chainClient.registryAddresses.merkleRoot,
    });
  });

  it("confirms strict ZKPass enrollment against the bound wallet without a server registration write", async () => {
    chainMode.enabled = true;
    chainMode.strict = true;
    chainMode.realProofs = true;
    const txHash = `0x${"1".repeat(64)}`;
    (chainClient.commitmentRegistry.verify as any).mockResolvedValue(true);
    (chainClient.waitForTx as any).mockResolvedValue({
      status: "success",
      from: address,
      to: chainClient.registryAddresses.commitment,
    });

    const response = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        uid: "user@example.com",
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
        chainTxHash: txHash,
      });

    expect(response.status).toBe(201);
    expect(chainClient.commitmentRegistry.verify).toHaveBeenCalledOnce();
    expect(chainClient.commitmentRegistry.verify).toHaveBeenCalledWith("123", address);
  });

  it("requires a strict ZKPass enrollment transaction even when the wallet-scoped commitment is already active", async () => {
    chainMode.enabled = true;
    chainMode.strict = true;
    chainMode.realProofs = true;
    (chainClient.commitmentRegistry.verify as any).mockResolvedValue(true);

    const response = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        uid: "user@example.com",
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
      });

    expect(response.status).toBe(422);
    expect(chainClient.waitForTx).not.toHaveBeenCalled();
  });

  it("rejects an invalid strict ZKPass enrollment receipt even when the wallet-scoped commitment is already active", async () => {
    chainMode.enabled = true;
    chainMode.strict = true;
    chainMode.realProofs = true;
    const txHash = `0x${"4".repeat(64)}`;
    (chainClient.commitmentRegistry.verify as any).mockResolvedValue(true);
    (chainClient.waitForTx as any).mockResolvedValue({
      status: "success",
      from: address,
      to: otherAddress,
    });

    const response = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        uid: "user@example.com",
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
        chainTxHash: txHash,
      });

    expect(response.status).toBe(409);
    expect(chainClient.waitForTx).toHaveBeenCalledWith(txHash);
  });

  it("confirms strict zkAuth enrollment against the bound wallet without a server root write", async () => {
    chainMode.enabled = true;
    chainMode.strict = true;
    const txHash = `0x${"2".repeat(64)}`;
    (chainClient.merkleRootRegistry.verifyActiveRoot as any).mockResolvedValue(true);
    (chainClient.waitForTx as any).mockResolvedValue({
      status: "success",
      from: address,
      to: chainClient.registryAddresses.merkleRoot,
    });

    const response = await request(app)
      .post("/v1/factors/zkauth/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        merkleRoot: "456",
        baseStep: Math.floor(Date.now() / 30_000),
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
        chainTxHash: txHash,
      });

    expect(response.status).toBe(201);
    expect(chainClient.merkleRootRegistry.verifyActiveRoot).toHaveBeenCalledOnce();
    expect(chainClient.merkleRootRegistry.verifyActiveRoot).toHaveBeenCalledWith("456", address);
  });

  it("revokes the selected factor under the same bound wallet identity in strict mode", async () => {
    chainMode.enabled = true;
    chainMode.strict = true;
    binding = { id: "binding-1", userId: "user-1", address, status: "active" };
    (prisma.factor.findUnique as any).mockResolvedValue({
      id: "factor-1",
      userId: "user-1",
      type: "zk_passwordless",
      status: "active",
      walletBindingId: "binding-1",
      commitment: "123",
    });
    (chainClient.commitmentRegistry.verify as any).mockResolvedValue(true);
    (chainClient.commitmentRegistry.revoke as any).mockResolvedValue(`0x${"3".repeat(64)}`);
    (chainClient.waitForTx as any).mockResolvedValue({ status: "success" });

    const response = await request(app)
      .delete("/v1/factors/factor-1")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({ walletProofToken: await walletProof("revoke") });

    expect(response.status).toBe(200);
    expect(chainClient.commitmentRegistry.revoke).toHaveBeenCalledWith("123", address);
    expect(chainClient.commitmentRegistry.verify).toHaveBeenCalledWith("123", address);
  });
});
