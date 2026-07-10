import express, { Router } from "express";
import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./config.js", () => ({
  config: {
    jwtSecret: "wallet-mfa-test-secret",
    refreshJwtSecret: "wallet-mfa-refresh-secret",
    jwtExpiresIn: "15m",
    refreshExpiresIn: "30d",
    webOrigin: "https://mfa.example.com",
    chainId: 300,
    redisUrl: undefined,
    commitmentRegistryAddress: "0x0000000000000000000000000000000000000011",
    merkleRootRegistryAddress: "0x0000000000000000000000000000000000000022",
    isStrictBlockchainMode: false,
    isRealZkPassProofMode: true,
    isDev: true,
  },
}));

const { prismaMock, verifyZkPass, verifyZkAuth, chainMock } = vi.hoisted(() => {
  const prismaMock: any = {
    session: { findFirst: vi.fn(), create: vi.fn(), updateMany: vi.fn() },
    user: { findUnique: vi.fn(), update: vi.fn() },
    walletBinding: { findUnique: vi.fn(), findFirst: vi.fn(), findMany: vi.fn(), upsert: vi.fn(), update: vi.fn(), updateMany: vi.fn() },
    walletCredentialBundle: { upsert: vi.fn(), delete: vi.fn() },
    factor: { findMany: vi.fn(), upsert: vi.fn(), updateMany: vi.fn() },
    credential: { findFirst: vi.fn() },
    recoveryCode: { findMany: vi.fn(), updateMany: vi.fn(), deleteMany: vi.fn(), createMany: vi.fn() },
    mfaChallenge: { updateMany: vi.fn() },
  };
  prismaMock.$transaction = vi.fn(async (callback: (tx: any) => unknown) => callback(prismaMock));
  return {
    prismaMock,
    verifyZkPass: vi.fn(),
    verifyZkAuth: vi.fn(),
    chainMock: {
      enabled: false,
      address: "0x00000000000000000000000000000000000000aa",
      registryAddresses: {
        commitment: "0x0000000000000000000000000000000000000011",
        merkleRoot: "0x0000000000000000000000000000000000000022",
      },
      waitForTx: vi.fn(),
      commitmentRegistry: { verify: vi.fn(), revoke: vi.fn() },
      merkleRootRegistry: { verifyActiveRoot: vi.fn(), revokeRoot: vi.fn() },
    },
  };
});
vi.mock("./db/prisma.js", () => ({ prisma: prismaMock }));

vi.mock("./zkp/passwordless.js", () => ({ verifyZKPassProof: verifyZkPass }));
vi.mock("./zkp/zkauth-proof.js", () => ({
  verifyZkAuthGroth16Proof: verifyZkAuth,
  normalizeZkAuthPublicSignals: (signals: string[]) => signals.length >= 4 ? {
    nullifier: signals[0], root: signals[1], timestep: signals[2], nonce: signals[3],
  } : null,
}));

vi.mock("./modules/chain/client.js", () => ({
  chainClient: chainMock,
}));

import request from "supertest";
import { errorMiddleware } from "./middleware/error.js";
import { config } from "./config.js";
import { reconcileWalletMfaEnrollments, registerWalletMfaRoutes } from "./modules/wallet-mfa.js";
import { sha256Hex, signAccessToken } from "./security.js";
import { createRecoveryCodeHash, hashPassword } from "./security.js";
import { getStore } from "./store.js";
import {
  mintRecoveryToken,
  mintWalletEnrollmentToken,
  mintWalletProof,
  verifyRecoveryToken,
  verifyWalletProof,
  walletProofStoreKey,
  walletEnrollmentStoreKey,
  walletRecoveryStoreKey,
} from "./wallet-tokens.js";

const address = "0xfcad0b19bb29d4674531d6f115237e16afce377c";
const accessToken = signAccessToken({
  userId: "user-1", email: "user@example.com", roles: ["member"], sessionId: "session-1",
});
const proof = {
  pi_a: ["1", "2"],
  pi_b: [["3", "4"], ["5", "6"]],
  pi_c: ["7", "8"],
  pub_signals: ["11", "12", "13", "14"],
};

function enrollmentPayload(challenge: any, walletProofToken: string, overrides: Record<string, unknown> = {}) {
  const nextProof = { ...proof, pub_signals: ["444", "222", "334", challenge.zkauthNonce] };
  return {
    enrollmentId: challenge.enrollmentId,
    walletProofToken,
    ciphertext: JSON.stringify({
      version: "x25519-xsalsa20-poly1305",
      nonce: Buffer.alloc(24).toString("base64"),
      ephemPublicKey: Buffer.alloc(32).toString("base64"),
      ciphertext: Buffer.from("opaque-wallet-bundle").toString("base64"),
    }),
    commitment: "111",
    merkleRoot: "222",
    baseStep: 333,
    zkauthTimestep: 334,
    zkpassProof: nextProof,
    zkauthProof: nextProof,
    zkpassCircuitVersion: "v1.0.0",
    zkauthCircuitVersion: "v1.0.0",
    ...overrides,
  };
}

function makeApp() {
  const app = express();
  app.use(express.json({ limit: "1mb" }));
  const router = Router();
  registerWalletMfaRoutes(router);
  app.use("/v1", router);
  app.use(errorMiddleware);
  return app;
}

async function activeWalletProof(purpose: "bind" | "login" | "rebind", walletAddress = address) {
  const token = mintWalletProof({
    purpose,
    userId: "user-1",
    address: walletAddress,
    challengeId: crypto.randomUUID(),
    ipHash: sha256Hex("::ffff:127.0.0.1"),
    userAgentHash: sha256Hex(""),
  });
  const payload = verifyWalletProof(token, purpose);
  await getStore().set(walletProofStoreKey(payload.jti), "1", 300_000);
  return token;
}

describe("wallet MFA enrollment and ordered login", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    (config as { isDev: boolean }).isDev = true;
    prismaMock.session.findFirst.mockResolvedValue({
      id: "session-1", userId: "user-1", factorsUsed: 2, factorsRequired: 2,
      expiresAt: new Date(Date.now() + 60_000),
    });
    prismaMock.user.findUnique.mockResolvedValue({ id: "user-1", email: "user@example.com", displayName: "User", roles: ["member"] });
    prismaMock.walletBinding.findUnique.mockResolvedValue(null);
    prismaMock.walletBinding.findFirst.mockResolvedValue(null);
    prismaMock.walletBinding.findMany.mockResolvedValue([]);
    prismaMock.walletBinding.upsert.mockResolvedValue({ id: "binding-1", userId: "user-1", address, status: "pending" });
    prismaMock.walletBinding.updateMany.mockResolvedValue({ count: 1 });
    prismaMock.walletCredentialBundle.upsert.mockResolvedValue({ id: "bundle-1" });
    prismaMock.walletCredentialBundle.delete.mockResolvedValue({});
    prismaMock.factor.findMany.mockResolvedValue([]);
    prismaMock.factor.upsert
      .mockResolvedValueOnce({ id: "factor-zkp", type: "zk_passwordless" })
      .mockResolvedValueOnce({ id: "factor-zkauth", type: "zk_totp" });
    prismaMock.factor.updateMany.mockResolvedValue({ count: 2 });
    prismaMock.recoveryCode.deleteMany.mockResolvedValue({ count: 0 });
    prismaMock.recoveryCode.createMany.mockResolvedValue({ count: 8 });
    prismaMock.recoveryCode.findMany.mockResolvedValue([]);
    prismaMock.recoveryCode.updateMany.mockResolvedValue({ count: 1 });
    prismaMock.mfaChallenge.updateMany.mockResolvedValue({ count: 1 });
    prismaMock.session.create.mockResolvedValue({ id: "new-session" });
    prismaMock.session.updateMany.mockResolvedValue({ count: 1 });
    prismaMock.user.update.mockResolvedValue({});
    verifyZkPass.mockResolvedValue(true);
    verifyZkAuth.mockResolvedValue(true);
    chainMock.enabled = false;
    chainMock.waitForTx.mockResolvedValue(null);
    chainMock.commitmentRegistry.verify.mockResolvedValue(true);
    chainMock.merkleRootRegistry.verifyActiveRoot.mockResolvedValue(true);
  });

  it("requires a bind-scoped wallet proof for enrollment", async () => {
    const app = makeApp();
    const wrong = mintWalletProof({ purpose: "login", userId: "user-1", address, challengeId: crypto.randomUUID() });
    const response = await request(app)
      .post("/v1/factors/wallet-mfa/enroll/challenge")
      .set("Authorization", `Bearer ${accessToken}`)
      .send({ walletProofToken: wrong });
    expect(response.status).toBe(401);
  });

  it("verifies both enrollment proofs and persists ciphertext only", async () => {
    const app = makeApp();
    const walletProofToken = await activeWalletProof("bind");
    const challenge = await request(app)
      .post("/v1/factors/wallet-mfa/enroll/challenge")
      .set("Authorization", `Bearer ${accessToken}`)
      .send({ walletProofToken });
    expect(challenge.status).toBe(201);
    expect((await request(app)
      .post("/v1/factors/wallet-mfa/enroll/challenge")
      .set("Authorization", `Bearer ${accessToken}`)
      .send({ walletProofToken })).status).toBe(401);

    proof.pub_signals = ["444", "222", "334", challenge.body.zkauthNonce];
    const ciphertext = JSON.stringify({
      version: "x25519-xsalsa20-poly1305",
      nonce: Buffer.alloc(24).toString("base64"),
      ephemPublicKey: Buffer.alloc(32).toString("base64"),
      ciphertext: Buffer.from("opaque-wallet-bundle").toString("base64"),
    });
    const prepared = await request(app)
      .post("/v1/factors/wallet-mfa/enroll/prepare")
      .set("Authorization", `Bearer ${accessToken}`)
      .send({
        enrollmentId: challenge.body.enrollmentId,
        walletProofToken,
        ciphertext,
        commitment: "111",
        merkleRoot: "222",
        baseStep: 333,
        zkauthTimestep: 334,
        zkpassProof: proof,
        zkauthProof: proof,
        zkpassCircuitVersion: "v1.0.0",
        zkauthCircuitVersion: "v1.0.0",
      });
    expect(prepared.status).toBe(201);
    expect(verifyZkPass).toHaveBeenCalledWith(proof, "user@example.com", expect.any(String), "111");
    expect(verifyZkAuth).toHaveBeenCalledWith(proof, "222", 334, challenge.body.zkauthNonce);
    expect(prismaMock.walletCredentialBundle.upsert).toHaveBeenCalledWith(expect.objectContaining({
      create: expect.objectContaining({ ciphertext, scheme: "x25519-xsalsa20-poly1305", version: 1 }),
    }));
    expect(JSON.stringify(prismaMock.walletCredentialBundle.upsert.mock.calls)).not.toContain("zkPassSecret");
    expect(prepared.body).toMatchObject({ enrollmentId: "binding-1", chainId: 300, walletAddress: address });
  });

  it("atomically binds a registration setup token to one wallet and reuses only the same enrollment", async () => {
    const app = makeApp();
    const setupToken = mintWalletEnrollmentToken({ userId: "user-1" });
    const { verifyWalletEnrollmentToken } = await import("./wallet-tokens.js");
    const setup = verifyWalletEnrollmentToken(setupToken);
    await getStore().set(walletEnrollmentStoreKey(setup.jti), JSON.stringify({ userId: "user-1" }), 300_000);

    const first = await request(app).post("/v1/factors/wallet-mfa/enroll/challenge").send({
      walletProofToken: await activeWalletProof("bind"), recoveryToken: setupToken,
    });
    const retry = await request(app).post("/v1/factors/wallet-mfa/enroll/challenge").send({
      walletProofToken: await activeWalletProof("bind"), recoveryToken: setupToken,
    });
    const otherAddress = "0x00000000000000000000000000000000000000ff";
    const differentWallet = await request(app).post("/v1/factors/wallet-mfa/enroll/challenge").send({
      walletProofToken: await activeWalletProof("bind", otherAddress), recoveryToken: setupToken,
    });

    expect(first.status).toBe(201);
    expect(retry.status).toBe(201);
    expect(retry.body.enrollmentId).toBe(first.body.enrollmentId);
    expect(differentWallet.status).toBe(409);
  });

  it("rejects a setup-token wallet swap before any enrollment DB mutation", async () => {
    const app = makeApp();
    const setupToken = mintWalletEnrollmentToken({ userId: "user-1" });
    const { verifyWalletEnrollmentToken } = await import("./wallet-tokens.js");
    const setup = verifyWalletEnrollmentToken(setupToken);
    await getStore().set(walletEnrollmentStoreKey(setup.jti), JSON.stringify({ userId: "user-1" }), 300_000);
    const walletProofToken = await activeWalletProof("bind");
    const challenge = await request(app).post("/v1/factors/wallet-mfa/enroll/challenge")
      .send({ walletProofToken, recoveryToken: setupToken });
    const otherAddress = "0x00000000000000000000000000000000000000ff";
    prismaMock.$transaction.mockClear();
    prismaMock.factor.upsert.mockClear();

    const response = await request(app).post("/v1/factors/wallet-mfa/enroll/prepare").send(enrollmentPayload(
      challenge.body,
      await activeWalletProof("bind", otherAddress),
      { recoveryToken: setupToken }
    ));
    expect(response.status).toBe(409);
    expect(prismaMock.$transaction).not.toHaveBeenCalled();
    expect(prismaMock.factor.upsert).not.toHaveBeenCalled();
  });

  it("keeps a registration setup grant valid from challenge through prepare and complete", async () => {
    const app = makeApp();
    const setupToken = mintWalletEnrollmentToken({ userId: "user-1" });
    const { verifyWalletEnrollmentToken } = await import("./wallet-tokens.js");
    const setup = verifyWalletEnrollmentToken(setupToken);
    await getStore().set(walletEnrollmentStoreKey(setup.jti), JSON.stringify({ userId: "user-1" }), 300_000);
    const walletProofToken = await activeWalletProof("bind");
    const challenge = await request(app).post("/v1/factors/wallet-mfa/enroll/challenge")
      .send({ walletProofToken, recoveryToken: setupToken });
    prismaMock.walletBinding.upsert.mockImplementation(async (args: any) => ({
      id: args.create.id, userId: "user-1", address, status: "pending",
    }));
    const prepared = await request(app).post("/v1/factors/wallet-mfa/enroll/prepare").send(enrollmentPayload(
      challenge.body,
      walletProofToken,
      { recoveryToken: setupToken }
    ));
    expect(prepared.status).toBe(201);
    prismaMock.walletBinding.findUnique.mockResolvedValue({
      id: prepared.body.enrollmentId, userId: "user-1", address, status: "active", recoveryCodesIssuedAt: null,
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "active", commitment: "111" },
        { id: "factor-zkauth", type: "zk_totp", status: "active", merkleRoot: "222" },
      ],
    });

    const completed = await request(app).post("/v1/factors/wallet-mfa/enroll/complete")
      .send({ enrollmentId: prepared.body.enrollmentId, recoveryToken: setupToken });
    expect(completed.status).toBe(200);
    expect(completed.body.recoveryCodes).toHaveLength(8);
    expect(await getStore().get(walletEnrollmentStoreKey(setup.jti))).toBeNull();
  });

  it("requires explicit legacy factor migration before wallet prepare can overwrite values", async () => {
    const app = makeApp();
    const walletProofToken = await activeWalletProof("bind");
    const challenge = await request(app).post("/v1/factors/wallet-mfa/enroll/challenge")
      .set("Authorization", `Bearer ${accessToken}`).send({ walletProofToken });
    prismaMock.factor.findMany.mockResolvedValue([
      { id: "legacy-zkp", userId: "user-1", type: "zk_passwordless", status: "active", walletBindingId: null, commitment: "999" },
    ]);
    prismaMock.$transaction.mockClear();

    const response = await request(app).post("/v1/factors/wallet-mfa/enroll/prepare")
      .set("Authorization", `Bearer ${accessToken}`).send(enrollmentPayload(challenge.body, walletProofToken));
    expect(response.status).toBe(409);
    expect(response.body.error).toContain("migration_required");
    expect(prismaMock.$transaction).not.toHaveBeenCalled();
    expect(prismaMock.factor.upsert).not.toHaveBeenCalled();
  });

  it("does not accept a DB-revoked legacy factor when strict chain ownership cannot be proven", async () => {
    const app = makeApp();
    chainMock.enabled = true;
    const walletProofToken = await activeWalletProof("bind");
    const challenge = await request(app).post("/v1/factors/wallet-mfa/enroll/challenge")
      .set("Authorization", `Bearer ${accessToken}`).send({ walletProofToken });
    prismaMock.factor.findMany.mockResolvedValue([
      { id: "legacy-zkp", userId: "user-1", type: "zk_passwordless", status: "revoked", walletBindingId: null, commitment: "999" },
    ]);
    const response = await request(app).post("/v1/factors/wallet-mfa/enroll/prepare")
      .set("Authorization", `Bearer ${accessToken}`).send(enrollmentPayload(challenge.body, walletProofToken));
    expect(response.status).toBe(409);
    expect(response.body.error).toContain("ownership cannot be proven");
    expect(prismaMock.factor.upsert).not.toHaveBeenCalled();
  });

  it("allows migration only after the bound old value is DB-revoked and exactly inactive on-chain", async () => {
    const app = makeApp();
    chainMock.enabled = true;
    const currentBinding = { id: "binding-1", userId: "user-1", address, status: "active" };
    prismaMock.walletBinding.findUnique.mockResolvedValue(currentBinding);
    prismaMock.factor.findMany.mockResolvedValue([
      {
        id: "old-zkp", userId: "user-1", type: "zk_passwordless", status: "revoked",
        walletBindingId: "binding-1", commitment: "999",
      },
    ]);
    chainMock.commitmentRegistry.verify.mockResolvedValue(false);
    const walletProofToken = await activeWalletProof("bind");
    const challenge = await request(app).post("/v1/factors/wallet-mfa/enroll/challenge")
      .set("Authorization", `Bearer ${accessToken}`).send({ walletProofToken });

    const response = await request(app).post("/v1/factors/wallet-mfa/enroll/prepare")
      .set("Authorization", `Bearer ${accessToken}`).send(enrollmentPayload(challenge.body, walletProofToken));
    expect(response.status).toBe(201);
    expect(chainMock.commitmentRegistry.verify).toHaveBeenCalledWith("999", address);
    expect(prismaMock.factor.upsert).toHaveBeenCalled();
  });

  it("rejects an enrollment zkAuth timestep outside the generated tree window", async () => {
    const app = makeApp();
    const walletProofToken = await activeWalletProof("bind");
    const challenge = await request(app)
      .post("/v1/factors/wallet-mfa/enroll/challenge")
      .set("Authorization", `Bearer ${accessToken}`)
      .send({ walletProofToken });
    proof.pub_signals = ["444", "222", "589", challenge.body.zkauthNonce];
    const response = await request(app)
      .post("/v1/factors/wallet-mfa/enroll/prepare")
      .set("Authorization", `Bearer ${accessToken}`)
      .send({
        enrollmentId: challenge.body.enrollmentId,
        walletProofToken,
        ciphertext: JSON.stringify({
          version: "x25519-xsalsa20-poly1305",
          nonce: Buffer.alloc(24).toString("base64"),
          ephemPublicKey: Buffer.alloc(32).toString("base64"),
          ciphertext: Buffer.from("opaque").toString("base64"),
        }),
        commitment: "111",
        merkleRoot: "222",
        baseStep: 333,
        zkauthTimestep: 589,
        zkpassProof: proof,
        zkauthProof: proof,
        zkpassCircuitVersion: "v1.0.0",
        zkauthCircuitVersion: "v1.0.0",
      });
    expect(response.status).toBe(401);
    expect(verifyZkAuth).not.toHaveBeenCalled();
  });

  it("does not allow zkAuth verification before ZKPass", async () => {
    const app = makeApp();
    const flowId = crypto.randomUUID();
    const response = await request(app)
      .post("/v1/auth/wallet/verify-zkauth")
      .send({ flowId, proof });
    expect(response.status).toBe(410);
  });

  it("activates both factors only after successful wallet-to-registry receipts and exact chain state", async () => {
    const app = makeApp();
    chainMock.enabled = true;
    prismaMock.walletBinding.findUnique.mockResolvedValue({
      id: "550e8400-e29b-41d4-a716-446655440000",
      userId: "user-1",
      address,
      status: "pending",
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "pending_chain_confirm", commitment: "111" },
        { id: "factor-zkauth", type: "zk_totp", status: "pending_chain_confirm", merkleRoot: "222" },
      ],
    });
    chainMock.commitmentRegistry.verify.mockResolvedValueOnce(false);
    const body = {
      enrollmentId: "550e8400-e29b-41d4-a716-446655440000",
      commitmentTxHash: `0x${"11".repeat(32)}`,
      rootTxHash: `0x${"22".repeat(32)}`,
    };
    chainMock.waitForTx
      .mockResolvedValueOnce({ status: "success", blockNumber: 10, from: address, to: chainMock.registryAddresses.commitment })
      .mockResolvedValueOnce({ status: "success", blockNumber: 11, from: address, to: chainMock.registryAddresses.merkleRoot });
    const unconfirmed = await request(app)
      .post("/v1/factors/wallet-mfa/enroll/complete")
      .set("Authorization", `Bearer ${accessToken}`)
      .send(body);
    expect(unconfirmed.status).toBe(409);

    chainMock.commitmentRegistry.verify.mockResolvedValue(true);
    chainMock.waitForTx
      .mockResolvedValueOnce({ status: "success", blockNumber: 10, from: address, to: chainMock.registryAddresses.commitment })
      .mockResolvedValueOnce({ status: "success", blockNumber: 11, from: address, to: chainMock.registryAddresses.merkleRoot });
    const confirmed = await request(app)
      .post("/v1/factors/wallet-mfa/enroll/complete")
      .set("Authorization", `Bearer ${accessToken}`)
      .send(body);
    expect(confirmed.status).toBe(200);
    expect(confirmed.body.recoveryCodes).toHaveLength(8);
    expect(chainMock.commitmentRegistry.verify).toHaveBeenLastCalledWith("111", address);
    expect(chainMock.merkleRootRegistry.verifyActiveRoot).toHaveBeenLastCalledWith("222", address);
    expect(prismaMock.factor.updateMany).toHaveBeenCalledWith(expect.objectContaining({
      data: expect.objectContaining({ status: "active" }),
    }));
    expect(prismaMock.walletBinding.update).toHaveBeenCalledWith(expect.objectContaining({
      data: expect.objectContaining({ status: "active" }),
    }));
  });

  it("persists transaction hashes but rejects a receipt from the wrong wallet", async () => {
    const app = makeApp();
    chainMock.enabled = true;
    const binding = {
      id: "550e8400-e29b-41d4-a716-446655440000", userId: "user-1", address, status: "pending",
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "pending_chain_confirm", commitment: "111" },
        { id: "factor-zkauth", type: "zk_totp", status: "pending_chain_confirm", merkleRoot: "222" },
      ],
    };
    prismaMock.walletBinding.findUnique.mockResolvedValue(binding);
    chainMock.commitmentRegistry.verify.mockResolvedValue(true);
    chainMock.merkleRootRegistry.verifyActiveRoot.mockResolvedValue(true);
    chainMock.waitForTx
      .mockResolvedValueOnce({ status: "success", blockNumber: 10, from: "0x00000000000000000000000000000000000000ff", to: chainMock.registryAddresses.commitment })
      .mockResolvedValueOnce({ status: "success", blockNumber: 11, from: address, to: chainMock.registryAddresses.merkleRoot });

    const response = await request(app).post("/v1/factors/wallet-mfa/enroll/complete")
      .set("Authorization", `Bearer ${accessToken}`).send({
        enrollmentId: binding.id,
        commitmentTxHash: `0x${"11".repeat(32)}`,
        rootTxHash: `0x${"22".repeat(32)}`,
      });

    expect(response.status).toBe(409);
    expect(prismaMock.factor.updateMany).toHaveBeenCalledWith({
      where: { id: "factor-zkp" }, data: { chainTxHash: `0x${"11".repeat(32)}` },
    });
    expect(prismaMock.walletBinding.update).not.toHaveBeenCalledWith(expect.objectContaining({
      data: expect.objectContaining({ status: "active" }),
    }));
  });

  it("rejects a known failed receipt even when exact scoped state is active", async () => {
    const app = makeApp();
    chainMock.enabled = true;
    const binding = {
      id: "550e8400-e29b-41d4-a716-446655440000", userId: "user-1", address, status: "pending",
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "pending_chain_confirm", commitment: "111" },
        { id: "factor-zkauth", type: "zk_totp", status: "pending_chain_confirm", merkleRoot: "222" },
      ],
    };
    prismaMock.walletBinding.findUnique.mockResolvedValue(binding);
    chainMock.commitmentRegistry.verify.mockResolvedValue(true);
    chainMock.merkleRootRegistry.verifyActiveRoot.mockResolvedValue(true);
    chainMock.waitForTx
      .mockResolvedValueOnce({ status: "failed", blockNumber: 10, from: address, to: chainMock.registryAddresses.commitment })
      .mockResolvedValueOnce({ status: "success", blockNumber: 11, from: address, to: chainMock.registryAddresses.merkleRoot });

    const response = await request(app).post("/v1/factors/wallet-mfa/enroll/complete")
      .set("Authorization", `Bearer ${accessToken}`).send({
        enrollmentId: binding.id,
        commitmentTxHash: `0x${"11".repeat(32)}`,
        rootTxHash: `0x${"22".repeat(32)}`,
      });

    expect(response.status).toBe(409);
  });

  it("accepts receipt timeouts only when exact scoped state is active", async () => {
    const app = makeApp();
    chainMock.enabled = true;
    prismaMock.walletBinding.findUnique.mockResolvedValue({
      id: "550e8400-e29b-41d4-a716-446655440000", userId: "user-1", address, status: "pending", recoveryCodesIssuedAt: null,
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "pending_chain_confirm", commitment: "111" },
        { id: "factor-zkauth", type: "zk_totp", status: "pending_chain_confirm", merkleRoot: "222" },
      ],
    });
    chainMock.waitForTx.mockResolvedValue(null);
    chainMock.commitmentRegistry.verify.mockResolvedValue(true);
    chainMock.merkleRootRegistry.verifyActiveRoot.mockResolvedValue(true);

    const response = await request(app).post("/v1/factors/wallet-mfa/enroll/complete")
      .set("Authorization", `Bearer ${accessToken}`).send({
        enrollmentId: "550e8400-e29b-41d4-a716-446655440000",
        commitmentTxHash: `0x${"11".repeat(32)}`,
        rootTxHash: `0x${"22".repeat(32)}`,
      });
    expect(response.status).toBe(200);
    expect(response.body.recoveryCodes).toHaveLength(8);
  });

  it("reconciles timed-out transactions after exact wallet-scoped state appears", async () => {
    chainMock.enabled = true;
    const pending = {
      id: "binding-1", userId: "user-1", address, status: "pending",
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "pending_chain_confirm", commitment: "111", chainTxHash: `0x${"11".repeat(32)}` },
        { id: "factor-zkauth", type: "zk_totp", status: "pending_chain_confirm", merkleRoot: "222", chainTxHash: `0x${"22".repeat(32)}` },
      ],
    };
    prismaMock.walletBinding.findMany.mockResolvedValue([pending]);
    chainMock.waitForTx.mockResolvedValue(null);
    chainMock.commitmentRegistry.verify.mockResolvedValue(true);
    chainMock.merkleRootRegistry.verifyActiveRoot.mockResolvedValue(true);

    await expect(reconcileWalletMfaEnrollments(10)).resolves.toEqual({ scanned: 1, activated: 1, pending: 0, recoveriesReady: 0 });
    expect(prismaMock.factor.updateMany).toHaveBeenCalledWith(expect.objectContaining({
      where: expect.objectContaining({ walletBindingId: "binding-1" }),
      data: expect.objectContaining({ status: "active" }),
    }));
  });

  it("keeps absent chain state pending and repeated reconciliation idempotent", async () => {
    chainMock.enabled = true;
    const pending = {
      id: "binding-1", userId: "user-1", address, status: "pending",
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "pending_chain_confirm", commitment: "111", chainTxHash: `0x${"11".repeat(32)}` },
        { id: "factor-zkauth", type: "zk_totp", status: "pending_chain_confirm", merkleRoot: "222", chainTxHash: `0x${"22".repeat(32)}` },
      ],
    };
    prismaMock.walletBinding.findMany.mockResolvedValueOnce([pending]).mockResolvedValueOnce([]);
    chainMock.waitForTx.mockResolvedValue(null);
    chainMock.commitmentRegistry.verify.mockResolvedValue(false);
    chainMock.merkleRootRegistry.verifyActiveRoot.mockResolvedValue(false);

    await expect(reconcileWalletMfaEnrollments(10)).resolves.toEqual({ scanned: 1, activated: 0, pending: 1, recoveriesReady: 0 });
    await expect(reconcileWalletMfaEnrollments(10)).resolves.toEqual({ scanned: 0, activated: 0, pending: 0, recoveriesReady: 0 });
    expect(prismaMock.walletBinding.update).not.toHaveBeenCalledWith(expect.objectContaining({
      data: expect.objectContaining({ status: "active" }),
    }));
  });

  it("does not reconcile known-invalid receipts even if scoped state is active", async () => {
    chainMock.enabled = true;
    prismaMock.walletBinding.findMany.mockResolvedValue([{
      id: "binding-1", userId: "user-1", address, status: "pending",
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "pending_chain_confirm", commitment: "111", chainTxHash: `0x${"11".repeat(32)}` },
        { id: "factor-zkauth", type: "zk_totp", status: "pending_chain_confirm", merkleRoot: "222", chainTxHash: `0x${"22".repeat(32)}` },
      ],
    }]);
    chainMock.waitForTx
      .mockResolvedValueOnce({ status: "success", blockNumber: 10, from: "0x00000000000000000000000000000000000000ff", to: chainMock.registryAddresses.commitment })
      .mockResolvedValueOnce(null);
    chainMock.commitmentRegistry.verify.mockResolvedValue(true);
    chainMock.merkleRootRegistry.verifyActiveRoot.mockResolvedValue(true);

    await expect(reconcileWalletMfaEnrollments()).resolves.toEqual({ scanned: 1, activated: 0, pending: 1, recoveriesReady: 0 });
  });

  it("durably marks staged recovery ready only after both scoped factors are inactive", async () => {
    chainMock.enabled = true;
    prismaMock.walletBinding.findMany
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([{
        id: "binding-1", userId: "user-1", address, status: "recovery_pending", recoveryJti: "recovery-jti",
        factors: [
          { id: "factor-zkp", type: "zk_passwordless", status: "active", commitment: "111" },
          { id: "factor-zkauth", type: "zk_totp", status: "active", merkleRoot: "222" },
        ],
      }]);
    chainMock.commitmentRegistry.verify.mockResolvedValue(false);
    chainMock.merkleRootRegistry.verifyActiveRoot.mockResolvedValue(false);

    await expect(reconcileWalletMfaEnrollments()).resolves.toEqual({
      scanned: 0, activated: 0, pending: 0, recoveriesReady: 1,
    });
    expect(prismaMock.walletBinding.update).toHaveBeenCalledWith({
      where: { id: "binding-1" }, data: { recoveryChainConfirmedAt: expect.any(Date) },
    });
  });

  it("issues recovery codes once after background reconciliation activated the factors", async () => {
    const app = makeApp();
    const active = {
      id: "550e8400-e29b-41d4-a716-446655440000", userId: "user-1", address, status: "active", recoveryCodesIssuedAt: null,
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "active", commitment: "111" },
        { id: "factor-zkauth", type: "zk_totp", status: "active", merkleRoot: "222" },
      ],
    };
    prismaMock.walletBinding.findUnique.mockResolvedValueOnce(active).mockResolvedValueOnce({
      ...active, recoveryCodesIssuedAt: new Date(),
    });
    const first = await request(app).post("/v1/factors/wallet-mfa/enroll/complete")
      .set("Authorization", `Bearer ${accessToken}`).send({ enrollmentId: active.id });
    const second = await request(app).post("/v1/factors/wallet-mfa/enroll/complete")
      .set("Authorization", `Bearer ${accessToken}`).send({ enrollmentId: active.id });
    expect(first.body.recoveryCodes).toHaveLength(8);
    expect(second.body.recoveryCodes).toEqual([]);
    expect(prismaMock.recoveryCode.createMany).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["development", true, false],
    ["production", false, true],
  ])("requires ordered proofs and issues the common refresh cookie in %s", async (_environment, isDev, expectSecure) => {
    (config as { isDev: boolean }).isDev = isDev;
    const app = makeApp();
    const walletProofToken = await activeWalletProof("login");
    prismaMock.walletBinding.findUnique.mockResolvedValue({
      id: "binding-1", userId: "user-1", address, status: "active",
      credentialBundle: { ciphertext: "encrypted-only", scheme: "x25519-xsalsa20-poly1305", version: 1 },
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "active", walletBindingId: "binding-1", commitment: "111" },
        { id: "factor-zkauth", type: "zk_totp", status: "active", walletBindingId: "binding-1", merkleRoot: "222" },
      ],
      user: { id: "user-1", email: "user@example.com", displayName: "User", roles: ["member"] },
    });
    const started = await request(app).post("/v1/auth/wallet/start").send({ walletProofToken });
    expect(started.status).toBe(201);
    expect(started.body.encryptedBundle).toBe("encrypted-only");
    expect((await request(app).post("/v1/auth/wallet/start").send({ walletProofToken })).status).toBe(401);

    const early = await request(app)
      .post("/v1/auth/wallet/verify-zkauth")
      .send({ flowId: started.body.flowId, proof });
    expect(early.status).toBe(409);

    const restarted = await request(app).post("/v1/auth/wallet/start").send({ walletProofToken: await activeWalletProof("login") });
    const initialStep = restarted.body.zkauth.timestep as number;
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue((initialStep + 2) * 30_000);
    const zkp = await request(app)
      .post("/v1/auth/wallet/verify-zkpass")
      .send({ flowId: restarted.body.flowId, proof });
    nowSpy.mockRestore();
    expect(zkp.status).toBe(200);
    expect(zkp.body.status).toBe("requires_zkauth");
    expect(zkp.body.timestep).toBe(initialStep + 2);

    proof.pub_signals = ["999", "222", String(zkp.body.timestep + 1), zkp.body.nonce];
    const done = await request(app)
      .post("/v1/auth/wallet/verify-zkauth")
      .send({ flowId: restarted.body.flowId, proof });
    expect(done.status).toBe(200);
    expect(verifyZkAuth).toHaveBeenLastCalledWith(proof, "222", zkp.body.timestep + 1, zkp.body.nonce);
    expect(done.body.accessToken).toEqual(expect.any(String));
    const cookie = done.headers["set-cookie"]?.[0] ?? "";
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Strict");
    expect(cookie).toContain("Path=/v1/auth");
    expect(cookie).toContain("Max-Age=2592000");
    expect(cookie.includes("; Secure")).toBe(expectSecure);
    expect((await request(app).post("/v1/auth/wallet/verify-zkauth").send({ flowId: restarted.body.flowId, proof })).status).toBe(410);
  });

  it("rejects a flow that began before wallet recovery changed the binding state", async () => {
    const app = makeApp();
    const activeBinding = {
      id: "binding-1", userId: "user-1", address, status: "active",
      credentialBundle: { ciphertext: "encrypted-only", scheme: "x25519-xsalsa20-poly1305", version: 1 },
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "active", walletBindingId: "binding-1", commitment: "111" },
        { id: "factor-zkauth", type: "zk_totp", status: "active", walletBindingId: "binding-1", merkleRoot: "222" },
      ],
      user: { id: "user-1", email: "user@example.com", displayName: "User", roles: ["member"] },
    };
    prismaMock.walletBinding.findUnique.mockResolvedValue(activeBinding);
    const started = await request(app).post("/v1/auth/wallet/start")
      .send({ walletProofToken: await activeWalletProof("login") });
    const zkp = await request(app).post("/v1/auth/wallet/verify-zkpass")
      .send({ flowId: started.body.flowId, proof });
    proof.pub_signals = ["999", "222", String(zkp.body.timestep), zkp.body.nonce];
    prismaMock.walletBinding.findUnique.mockResolvedValue({ ...activeBinding, status: "recovery_pending" });

    const response = await request(app).post("/v1/auth/wallet/verify-zkauth")
      .send({ flowId: started.body.flowId, proof });

    expect(response.status).toBe(409);
    expect(prismaMock.session.create).not.toHaveBeenCalled();
  });

  it("fails closed when strict chain state was revoked after the flow started", async () => {
    const app = makeApp();
    chainMock.enabled = true;
    const activeBinding = {
      id: "binding-1", userId: "user-1", address, status: "active",
      credentialBundle: { ciphertext: "encrypted-only", scheme: "x25519-xsalsa20-poly1305", version: 1 },
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "active", walletBindingId: "binding-1", commitment: "111" },
        { id: "factor-zkauth", type: "zk_totp", status: "active", walletBindingId: "binding-1", merkleRoot: "222" },
      ],
      user: { id: "user-1", email: "user@example.com", displayName: "User", roles: ["member"] },
    };
    prismaMock.walletBinding.findUnique.mockResolvedValue(activeBinding);
    const started = await request(app).post("/v1/auth/wallet/start")
      .send({ walletProofToken: await activeWalletProof("login") });
    const zkp = await request(app).post("/v1/auth/wallet/verify-zkpass")
      .send({ flowId: started.body.flowId, proof });
    proof.pub_signals = ["999", "222", String(zkp.body.timestep), zkp.body.nonce];
    chainMock.commitmentRegistry.verify.mockResolvedValue(false);

    const response = await request(app).post("/v1/auth/wallet/verify-zkauth")
      .send({ flowId: started.body.flowId, proof });

    expect(response.status).toBe(409);
    expect(chainMock.commitmentRegistry.verify).toHaveBeenCalledWith("111", address);
    expect(prismaMock.session.create).not.toHaveBeenCalled();
  });

  it("rejects a login zkAuth proof outside the refreshed server step window", async () => {
    const app = makeApp();
    prismaMock.walletBinding.findUnique.mockResolvedValue({
      id: "binding-1", userId: "user-1", address, status: "active",
      credentialBundle: { ciphertext: "encrypted-only", scheme: "x25519-xsalsa20-poly1305", version: 1 },
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "active", commitment: "111" },
        { id: "factor-zkauth", type: "zk_totp", status: "active", merkleRoot: "222" },
      ],
      user: { id: "user-1", email: "user@example.com", displayName: "User", roles: ["member"] },
    });
    const started = await request(app).post("/v1/auth/wallet/start").send({ walletProofToken: await activeWalletProof("login") });
    const zkp = await request(app).post("/v1/auth/wallet/verify-zkpass").send({ flowId: started.body.flowId, proof });
    proof.pub_signals = ["999", "222", String(zkp.body.timestep + 2), zkp.body.nonce];
    verifyZkAuth.mockClear();
    const rejected = await request(app).post("/v1/auth/wallet/verify-zkauth").send({ flowId: started.body.flowId, proof });
    expect(rejected.status).toBe(401);
    expect(verifyZkAuth).not.toHaveBeenCalled();
  });

  it("rejects a wallet proof when the request context changes after SIWE", async () => {
    const app = makeApp();
    const walletProofToken = await activeWalletProof("login");
    prismaMock.walletBinding.findUnique.mockResolvedValue({
      id: "binding-1", userId: "user-1", address, status: "active",
      credentialBundle: { ciphertext: "encrypted-only", scheme: "x25519-xsalsa20-poly1305", version: 1 },
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "active", commitment: "111" },
        { id: "factor-zkauth", type: "zk_totp", status: "active", merkleRoot: "222" },
      ],
      user: { id: "user-1", email: "user@example.com", displayName: "User", roles: ["member"] },
    });
    const response = await request(app)
      .post("/v1/auth/wallet/start")
      .set("User-Agent", "changed-after-signature")
      .send({ walletProofToken });
    expect(response.status).toBe(403);
  });

  it("uses password plus a one-time account recovery code without issuing an app session", async () => {
    const app = makeApp();
    prismaMock.user.findUnique.mockResolvedValue({ id: "user-1", email: "user@example.com" });
    prismaMock.credential.findFirst.mockResolvedValue({ passwordHash: await hashPassword("CorrectPassword1!") });
    prismaMock.recoveryCode.findMany.mockResolvedValue([
      { id: "recovery-1", codeHash: await createRecoveryCodeHash("ABCD1234"), usedAt: null },
    ]);
    const response = await request(app)
      .post("/v1/auth/recovery/start")
      .send({ email: "user@example.com", password: "CorrectPassword1!", recoveryCode: "ABCD1234" });
    expect(response.status).toBe(200);
    expect(response.body.recoveryToken).toEqual(expect.any(String));
    expect(response.body.accessToken).toBeUndefined();
    expect(response.headers["set-cookie"]).toEqual(expect.arrayContaining([
      expect.stringMatching(/refreshToken=;.*Max-Age=0/),
    ]));
    expect(prismaMock.recoveryCode.updateMany).toHaveBeenCalledWith(expect.objectContaining({
      where: { id: "recovery-1", usedAt: null },
      data: expect.objectContaining({ usedAt: expect.any(Date) }),
    }));
    expect(prismaMock.session.create).not.toHaveBeenCalled();
    expect(prismaMock.session.updateMany).toHaveBeenCalledWith({
      where: { userId: "user-1", revokedAt: null },
      data: { revokedAt: expect.any(Date) },
    });
  });

  it("does not consume a recovery code when binding transition fails", async () => {
    const app = makeApp();
    prismaMock.user.findUnique.mockResolvedValue({ id: "user-1", email: "user@example.com" });
    prismaMock.credential.findFirst.mockResolvedValue({ passwordHash: await hashPassword("CorrectPassword1!") });
    prismaMock.recoveryCode.findMany.mockResolvedValue([
      { id: "recovery-1", codeHash: await createRecoveryCodeHash("ABCD1234"), usedAt: null },
    ]);
    prismaMock.walletBinding.updateMany.mockResolvedValueOnce({ count: 0 }).mockResolvedValueOnce({ count: 1 });

    const first = await request(app).post("/v1/auth/recovery/start")
      .send({ email: "user@example.com", password: "CorrectPassword1!", recoveryCode: "ABCD1234" });
    const second = await request(app).post("/v1/auth/recovery/start")
      .send({ email: "user@example.com", password: "CorrectPassword1!", recoveryCode: "ABCD1234" });

    expect(first.status).toBe(409);
    expect(second.status).toBe(200);
    expect(prismaMock.$transaction).toHaveBeenCalledTimes(2);
  });

  it("rebinds only with matching recovery and wallet proofs and returns a setup token", async () => {
    const app = makeApp();
    const recoveryToken = mintRecoveryToken({ userId: "user-1" });
    const recovery = verifyRecoveryToken(recoveryToken);
    await getStore().set(walletRecoveryStoreKey(recovery.jti, "rebind"), "1", 300_000);
    const walletProofToken = await activeWalletProof("rebind");
    prismaMock.walletBinding.findUnique.mockResolvedValue({
      id: "binding-1", userId: "user-1", address: "0x1111111111111111111111111111111111111111", status: "recovery_pending",
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", commitment: "111" },
        { id: "factor-zkauth", type: "zk_totp", merkleRoot: "222" },
      ],
    });
    prismaMock.walletCredentialBundle.delete = vi.fn().mockResolvedValue({});
    const response = await request(app)
      .post("/v1/auth/recovery/rebind")
      .send({ recoveryToken, walletProofToken });
    expect(response.status).toBe(200);
    expect(response.body.setupToken).toEqual(expect.any(String));
    expect(response.body.accessToken).toBeUndefined();
    expect(prismaMock.walletCredentialBundle.delete).toHaveBeenCalledWith({ where: { bindingId: "binding-1" } });
    expect(prismaMock.walletBinding.update).toHaveBeenCalledWith(expect.objectContaining({
      data: expect.objectContaining({ address, status: "pending" }),
    }));
    const enrollChallenge = await request(app)
      .post("/v1/factors/wallet-mfa/enroll/challenge")
      .send({ walletProofToken: await activeWalletProof("bind"), recoveryToken: response.body.setupToken });
    expect(enrollChallenge.status).toBe(201);
  });

  it("rejects recovery rebind to a wallet owned by another user without consuming proofs", async () => {
    const app = makeApp();
    const recoveryToken = mintRecoveryToken({ userId: "user-1" });
    const recovery = verifyRecoveryToken(recoveryToken);
    await getStore().set(walletRecoveryStoreKey(recovery.jti, "rebind"), "1", 300_000);
    const walletProofToken = await activeWalletProof("rebind");
    const walletProof = verifyWalletProof(walletProofToken, "rebind");
    prismaMock.walletBinding.findFirst.mockResolvedValue({ id: "other-binding", userId: "user-2", address });

    const response = await request(app).post("/v1/auth/recovery/rebind").send({ recoveryToken, walletProofToken });
    expect(response.status).toBe(409);
    expect(await getStore().get(walletRecoveryStoreKey(recovery.jti, "rebind"))).toBe("1");
    expect(await getStore().get(walletProofStoreKey(walletProof.jti))).toBe("1");
    expect(prismaMock.walletCredentialBundle.delete).not.toHaveBeenCalled();
  });

  it("keeps recovery proofs and old credentials staged until both revocations settle, then retries idempotently", async () => {
    const app = makeApp();
    chainMock.enabled = true;
    const recoveryToken = mintRecoveryToken({ userId: "user-1" });
    const recovery = verifyRecoveryToken(recoveryToken);
    await getStore().set(walletRecoveryStoreKey(recovery.jti, "rebind"), "1", 300_000);
    const walletProofToken = await activeWalletProof("rebind");
    const walletProof = verifyWalletProof(walletProofToken, "rebind");
    const oldAddress = "0x1111111111111111111111111111111111111111";
    const factors = [
      { id: "factor-zkp", type: "zk_passwordless", status: "active", commitment: "111" },
      { id: "factor-zkauth", type: "zk_totp", status: "active", merkleRoot: "222" },
    ];
    prismaMock.walletBinding.findUnique
      .mockResolvedValueOnce({ id: "binding-1", userId: "user-1", address: oldAddress, status: "recovery_pending", factors })
      .mockResolvedValueOnce({
        id: "binding-1", userId: "user-1", address: oldAddress, status: "recovery_pending", factors,
        pendingAddress: address, recoveryJti: recovery.jti, recoveryWalletProofJti: walletProof.jti,
        commitmentRevokeTxHash: `0x${"33".repeat(32)}`, rootRevokeTxHash: `0x${"44".repeat(32)}`,
      });
    chainMock.commitmentRegistry.revoke.mockResolvedValue(`0x${"33".repeat(32)}`);
    chainMock.merkleRootRegistry.revokeRoot.mockResolvedValue(`0x${"44".repeat(32)}`);
    chainMock.commitmentRegistry.verify
      .mockResolvedValueOnce(true).mockResolvedValueOnce(true)
      .mockResolvedValueOnce(false).mockResolvedValueOnce(false);
    chainMock.merkleRootRegistry.verifyActiveRoot
      .mockResolvedValueOnce(true)
      .mockResolvedValueOnce(false).mockResolvedValueOnce(false);

    const first = await request(app).post("/v1/auth/recovery/rebind").send({ recoveryToken, walletProofToken });
    expect(first.status).toBe(409);
    expect(prismaMock.walletCredentialBundle.delete).not.toHaveBeenCalled();
    expect(await getStore().get(walletRecoveryStoreKey(recovery.jti, "rebind"))).toBe("1");
    expect(await getStore().get(walletProofStoreKey(walletProof.jti))).toBe("1");

    const second = await request(app).post("/v1/auth/recovery/rebind").send({ recoveryToken, walletProofToken });
    expect(second.status).toBe(200);
    expect(second.body.setupToken).toEqual(expect.any(String));
    expect(chainMock.commitmentRegistry.revoke).toHaveBeenCalledTimes(1);
    expect(chainMock.merkleRootRegistry.revokeRoot).toHaveBeenCalledTimes(1);
    expect(prismaMock.walletCredentialBundle.delete).toHaveBeenCalledTimes(1);
    expect(await getStore().get(walletRecoveryStoreKey(recovery.jti, "rebind"))).toBeNull();
    expect(await getStore().get(walletProofStoreKey(walletProof.jti))).toBeNull();
  });

  it("retries durable recovery revocations after known failed receipts", async () => {
    const app = makeApp();
    chainMock.enabled = true;
    const recoveryToken = mintRecoveryToken({ userId: "user-1" });
    const recovery = verifyRecoveryToken(recoveryToken);
    await getStore().set(walletRecoveryStoreKey(recovery.jti, "rebind"), "1", 300_000);
    const walletProofToken = await activeWalletProof("rebind");
    const walletProof = verifyWalletProof(walletProofToken, "rebind");
    prismaMock.walletBinding.findUnique.mockResolvedValue({
      id: "binding-1", userId: "user-1", address: "0x1111111111111111111111111111111111111111", status: "recovery_pending",
      pendingAddress: address, recoveryJti: recovery.jti, recoveryWalletProofJti: walletProof.jti,
      commitmentRevokeTxHash: `0x${"33".repeat(32)}`, rootRevokeTxHash: `0x${"44".repeat(32)}`,
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "active", commitment: "111" },
        { id: "factor-zkauth", type: "zk_totp", status: "active", merkleRoot: "222" },
      ],
    });
    chainMock.commitmentRegistry.verify.mockResolvedValue(true);
    chainMock.merkleRootRegistry.verifyActiveRoot.mockResolvedValue(true);
    chainMock.waitForTx
      .mockResolvedValueOnce({ status: "failed", blockNumber: 10, from: chainMock.address, to: chainMock.registryAddresses.commitment })
      .mockResolvedValueOnce({ status: "failed", blockNumber: 11, from: chainMock.address, to: chainMock.registryAddresses.merkleRoot });
    chainMock.commitmentRegistry.revoke.mockResolvedValue(`0x${"55".repeat(32)}`);
    chainMock.merkleRootRegistry.revokeRoot.mockResolvedValue(`0x${"66".repeat(32)}`);

    const response = await request(app).post("/v1/auth/recovery/rebind").send({ recoveryToken, walletProofToken });
    expect(response.status).toBe(409);
    expect(chainMock.commitmentRegistry.revoke).toHaveBeenCalledTimes(1);
    expect(chainMock.merkleRootRegistry.revokeRoot).toHaveBeenCalledTimes(1);
    expect(prismaMock.walletBinding.update).toHaveBeenCalledWith(expect.objectContaining({
      where: { id: "binding-1" }, data: expect.objectContaining({ commitmentRevokeTxHash: `0x${"55".repeat(32)}` }),
    }));
    expect(prismaMock.walletBinding.update).toHaveBeenCalledWith(expect.objectContaining({
      where: { id: "binding-1" }, data: expect.objectContaining({ rootRevokeTxHash: `0x${"66".repeat(32)}` }),
    }));
    expect(prismaMock.walletCredentialBundle.delete).not.toHaveBeenCalled();
  });

  it("resubmits a dropped recovery revoke only after the retry delay", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      const startedAt = new Date("2026-07-10T00:00:00.000Z");
      vi.setSystemTime(new Date(startedAt.getTime() + 61_000));
      const app = makeApp();
      chainMock.enabled = true;
      const recoveryToken = mintRecoveryToken({ userId: "user-1" });
      const recovery = verifyRecoveryToken(recoveryToken);
      await getStore().set(walletRecoveryStoreKey(recovery.jti, "rebind"), "1", 300_000);
      const walletProofToken = await activeWalletProof("rebind");
      const walletProof = verifyWalletProof(walletProofToken, "rebind");
      prismaMock.walletBinding.findUnique.mockResolvedValue({
        id: "binding-1", userId: "user-1", address: "0x1111111111111111111111111111111111111111", status: "recovery_pending",
        pendingAddress: address, recoveryJti: recovery.jti, recoveryWalletProofJti: walletProof.jti,
        commitmentRevokeTxHash: `0x${"33".repeat(32)}`, rootRevokeTxHash: `0x${"44".repeat(32)}`,
        commitmentRevokeAttemptedAt: startedAt, rootRevokeAttemptedAt: startedAt,
        factors: [
          { id: "factor-zkp", type: "zk_passwordless", status: "active", commitment: "111" },
          { id: "factor-zkauth", type: "zk_totp", status: "active", merkleRoot: "222" },
        ],
      });
      chainMock.commitmentRegistry.verify.mockResolvedValue(true);
      chainMock.merkleRootRegistry.verifyActiveRoot.mockResolvedValue(true);
      chainMock.waitForTx.mockResolvedValue(null);
      chainMock.commitmentRegistry.revoke.mockResolvedValue(`0x${"55".repeat(32)}`);
      chainMock.merkleRootRegistry.revokeRoot.mockResolvedValue(`0x${"66".repeat(32)}`);

      const response = await request(app).post("/v1/auth/recovery/rebind").send({ recoveryToken, walletProofToken });
      expect(response.status).toBe(409);
      expect(chainMock.commitmentRegistry.revoke).toHaveBeenCalledTimes(1);
      expect(chainMock.merkleRootRegistry.revokeRoot).toHaveBeenCalledTimes(1);
      expect(prismaMock.walletBinding.update).toHaveBeenCalledWith(expect.objectContaining({
        data: expect.objectContaining({ commitmentRevokeAttempts: { increment: 1 } }),
      }));
      expect(await getStore().get(walletRecoveryStoreKey(recovery.jti, "rebind"))).toBe("1");
    } finally {
      vi.useRealTimers();
    }
  });

  it("allows only a setup token bound to the same enrollment to complete recovery", async () => {
    const app = makeApp();
    const recoveryToken = mintRecoveryToken({ userId: "user-1" });
    const recovery = verifyRecoveryToken(recoveryToken);
    const enrollmentId = "550e8400-e29b-41d4-a716-446655440000";
    await getStore().set(walletRecoveryStoreKey(recovery.jti, "setup"), JSON.stringify({
      userId: "user-1", bindingId: enrollmentId, address, enrollmentId,
    }), 300_000);
    prismaMock.walletBinding.findUnique.mockResolvedValue({
      id: enrollmentId, userId: "user-1", address, status: "active", recoveryCodesIssuedAt: null,
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "active", commitment: "111" },
        { id: "factor-zkauth", type: "zk_totp", status: "active", merkleRoot: "222" },
      ],
    });

    const response = await request(app).post("/v1/factors/wallet-mfa/enroll/complete")
      .send({ enrollmentId, recoveryToken });
    expect(response.status).toBe(200);
    expect(response.body.recoveryCodes).toHaveLength(8);
    expect(response.body.accessToken).toBeUndefined();
    expect(await getStore().get(walletRecoveryStoreKey(recovery.jti, "setup"))).toBeNull();
  });

  it("allows a registration-only enrollment token to complete only its bound enrollment", async () => {
    const app = makeApp();
    const setupToken = mintWalletEnrollmentToken({ userId: "user-1" });
    const { verifyWalletEnrollmentToken } = await import("./wallet-tokens.js");
    const setup = verifyWalletEnrollmentToken(setupToken);
    const enrollmentId = "550e8400-e29b-41d4-a716-446655440000";
    await getStore().set(walletEnrollmentStoreKey(setup.jti), JSON.stringify({
      userId: "user-1", bindingId: enrollmentId, address, enrollmentId,
    }), 300_000);
    prismaMock.walletBinding.findUnique.mockResolvedValue({
      id: enrollmentId, userId: "user-1", address, status: "active", recoveryCodesIssuedAt: null,
      factors: [
        { id: "factor-zkp", type: "zk_passwordless", status: "active", commitment: "111" },
        { id: "factor-zkauth", type: "zk_totp", status: "active", merkleRoot: "222" },
      ],
    });

    const wrong = await request(app).post("/v1/factors/wallet-mfa/enroll/complete")
      .send({ enrollmentId: "550e8400-e29b-41d4-a716-446655440001", recoveryToken: setupToken });
    expect(wrong.status).toBe(409);
    expect(await getStore().get(walletEnrollmentStoreKey(setup.jti))).not.toBeNull();

    const response = await request(app).post("/v1/factors/wallet-mfa/enroll/complete")
      .send({ enrollmentId, recoveryToken: setupToken });
    expect(response.status).toBe(200);
    expect(response.body.recoveryCodes).toHaveLength(8);
    expect(response.body.accessToken).toBeUndefined();
    expect(await getStore().get(walletEnrollmentStoreKey(setup.jti))).toBeNull();
  });
});
