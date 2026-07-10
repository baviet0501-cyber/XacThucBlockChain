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
  },
}));

const { prismaMock, verifyZkPass, verifyZkAuth, chainMock } = vi.hoisted(() => {
  const prismaMock: any = {
    session: { findFirst: vi.fn(), create: vi.fn() },
    user: { findUnique: vi.fn(), update: vi.fn() },
    walletBinding: { findUnique: vi.fn(), upsert: vi.fn(), update: vi.fn() },
    walletCredentialBundle: { upsert: vi.fn() },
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
import { registerWalletMfaRoutes } from "./modules/wallet-mfa.js";
import { sha256Hex, signAccessToken } from "./security.js";
import { createRecoveryCodeHash, hashPassword } from "./security.js";
import { getStore } from "./store.js";
import { mintWalletProof, verifyWalletProof, walletProofStoreKey } from "./wallet-tokens.js";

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

function makeApp() {
  const app = express();
  app.use(express.json({ limit: "1mb" }));
  const router = Router();
  registerWalletMfaRoutes(router);
  app.use("/v1", router);
  app.use(errorMiddleware);
  return app;
}

async function activeWalletProof(purpose: "bind" | "login" | "rebind") {
  const token = mintWalletProof({
    purpose,
    userId: "user-1",
    address,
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
    prismaMock.session.findFirst.mockResolvedValue({ id: "session-1", userId: "user-1", expiresAt: new Date(Date.now() + 60_000) });
    prismaMock.user.findUnique.mockResolvedValue({ id: "user-1", email: "user@example.com", displayName: "User", roles: ["member"] });
    prismaMock.walletBinding.findUnique.mockResolvedValue(null);
    prismaMock.walletBinding.upsert.mockResolvedValue({ id: "binding-1", userId: "user-1", address, status: "pending" });
    prismaMock.walletCredentialBundle.upsert.mockResolvedValue({ id: "bundle-1" });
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
    prismaMock.user.update.mockResolvedValue({});
    verifyZkPass.mockResolvedValue(true);
    verifyZkAuth.mockResolvedValue(true);
    chainMock.enabled = false;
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

  it("activates both factors only after wallet-owned chain state is confirmed", async () => {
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
    const unconfirmed = await request(app)
      .post("/v1/factors/wallet-mfa/enroll/complete")
      .set("Authorization", `Bearer ${accessToken}`)
      .send(body);
    expect(unconfirmed.status).toBe(409);

    chainMock.commitmentRegistry.verify.mockResolvedValue(true);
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

  it("requires ZKPass then zkAuth and consumes both proof challenges", async () => {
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
    expect((await request(app).post("/v1/auth/wallet/verify-zkauth").send({ flowId: restarted.body.flowId, proof })).status).toBe(410);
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
    expect(prismaMock.recoveryCode.updateMany).toHaveBeenCalledWith(expect.objectContaining({
      where: { id: "recovery-1", usedAt: null },
      data: expect.objectContaining({ usedAt: expect.any(Date) }),
    }));
    expect(prismaMock.session.create).not.toHaveBeenCalled();
  });

  it("rebinds only with matching recovery and wallet proofs and returns a setup token", async () => {
    const app = makeApp();
    const { mintRecoveryToken, verifyRecoveryToken, walletRecoveryStoreKey } = await import("./wallet-tokens.js");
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
});
