import { beforeEach, describe, expect, it, vi } from "vitest";
import { encodeFunctionData } from "viem";

const chainMode = vi.hoisted(() => ({ enabled: false, strict: false, realProofs: false, chainId: 300 }));

vi.mock("./db/prisma.js", () => {
  const prisma = {
    user: { findUnique: vi.fn(), create: vi.fn(), update: vi.fn() },
    credential: { findFirst: vi.fn() },
    factor: { findUnique: vi.fn(), findFirst: vi.fn(), findMany: vi.fn(), create: vi.fn(), update: vi.fn(), updateMany: vi.fn() },
    session: { create: vi.fn(), findFirst: vi.fn(), updateMany: vi.fn() },
    mfaChallenge: { create: vi.fn(), findUnique: vi.fn(), updateMany: vi.fn() },
    authEvent: { create: vi.fn(), update: vi.fn(), findMany: vi.fn(), findUnique: vi.fn(), count: vi.fn(), groupBy: vi.fn() },
    auditAnchor: { upsert: vi.fn() },
    contractState: { findMany: vi.fn() },
    walletBinding: { findUnique: vi.fn(), create: vi.fn(), findMany: vi.fn(), update: vi.fn(), updateMany: vi.fn() },
    factorCredentialEnvelope: { upsert: vi.fn(), deleteMany: vi.fn() },
    recoveryCode: { createMany: vi.fn(), findMany: vi.fn(), updateMany: vi.fn(), deleteMany: vi.fn() },
    $transaction: vi.fn(),
  };
  prisma.$transaction = vi.fn(async (callback: any) => callback(prisma));
  return { prisma };
});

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
  verifyZKPassProof: vi.fn(),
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
import { verifyZKPassProof } from "./zkp/passwordless.js";
import { chainClient } from "./modules/chain/client.js";

const address = "0x1111111111111111111111111111111111111111";
const otherAddress = "0x2222222222222222222222222222222222222222";
const userAgent = "factor-test-agent";
const encryptedEnvelope = {
  ciphertext: JSON.stringify({
    version: "x25519-xsalsa20-poly1305",
    nonce: Buffer.alloc(24).toString("base64"),
    ephemPublicKey: Buffer.alloc(32).toString("base64"),
    ciphertext: Buffer.alloc(16).toString("base64"),
  }),
  scheme: "x25519-xsalsa20-poly1305",
  version: 1,
};
const commitmentEnrollmentAbi = [{
  type: "function",
  name: "register",
  inputs: [
    { name: "commitment", type: "bytes32" },
    { name: "uidHash", type: "bytes32" },
  ],
  outputs: [],
  stateMutability: "nonpayable",
}] as const;
const merkleRootEnrollmentAbi = [{
  type: "function",
  name: "setRoot",
  inputs: [{ name: "root", type: "bytes32" }],
  outputs: [],
  stateMutability: "nonpayable",
}] as const;

function bytes32(value: number): `0x${string}` {
  return `0x${value.toString(16).padStart(64, "0")}`;
}

function zkpassRegistrationInput(commitment = 123, uid = "user@example.com") {
  return encodeFunctionData({
    abi: commitmentEnrollmentAbi,
    functionName: "register",
    args: [bytes32(commitment), `0x${sha256Hex(uid.trim().toLowerCase())}`],
  });
}

function zkauthRegistrationInput(root = 456) {
  return encodeFunctionData({
    abi: merkleRootEnrollmentAbi,
    functionName: "setRoot",
    args: [bytes32(root)],
  });
}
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
    (verifyZKPassProof as any).mockResolvedValue(true);
    app = createApp();
  });

  async function walletProof(purpose: "enroll" | "revoke" | "rotate", walletAddress = address) {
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

  async function enrollmentChallenge() {
    const response = await request(app)
      .post("/v1/factors/zkpass/enrollment/challenge")
      .set("Authorization", `Bearer ${accessToken}`)
      .send({});
    expect(response.status).toBe(200);
    expect(response.body.uid).toMatch(/^[0-9a-f-]{36}$/i);
    const proof = {
        pi_a: ["0", "0"],
        pi_b: [["0", "0"], ["0", "0"]],
        pi_c: ["0", "0"],
        pub_signals: ["123"],
      };
    return {
      enrollmentId: response.body.enrollmentId as string,
      uid: response.body.uid as string,
      nonce: response.body.nonce as string,
      proof,
      enrollment: {
        uid: response.body.uid as string,
        enrollmentId: response.body.enrollmentId as string,
        proof,
        credentialEnvelope: encryptedEnvelope,
      },
    };
  }

  it("creates the first wallet binding for ZKPass and requires it for zkAuth", async () => {
    const zkp = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
        ...(await enrollmentChallenge()).enrollment,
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
        payloadVersion: 2,
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
        credentialEnvelope: encryptedEnvelope,
      });
    expect(zkauth.status).toBe(201);
    expect(prisma.walletBinding.create).toHaveBeenCalledTimes(1);
    expect((prisma.factor.create as any).mock.calls[1][0].data.walletBindingId).toBe("binding-1");
  });

  it("does not activate ZKPass enrollment with an invalid proof", async () => {
    const enrollmentId = "a".repeat(32);
    (verifyZKPassProof as any).mockResolvedValueOnce(false);
    await getStore().set(
      `zkpass:enrollment:${enrollmentId}`,
      JSON.stringify({
        userId: "user-1",
        uid: "user@example.com",
        nonce: "1",
      }),
      60_000
    );

    const response = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        uid: "user@example.com",
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
        enrollmentId,
        proof: {
          pi_a: ["0", "0"],
          pi_b: [["0", "0"], ["0", "0"]],
          pi_c: ["0", "0"],
          pub_signals: ["not-a-commitment"],
        },
        credentialEnvelope: encryptedEnvelope,
      });

    expect(response.status).toBe(401);
    expect(prisma.factor.create).not.toHaveBeenCalled();
  });

  it("rejects a malformed encrypted factor envelope as client input", async () => {
    const challenge = await enrollmentChallenge();
    const response = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        uid: challenge.uid,
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
        enrollmentId: challenge.enrollmentId,
        proof: challenge.proof,
        credentialEnvelope: { ...encryptedEnvelope, ciphertext: "{}" },
      });

    expect(response.status).toBe(422);
    expect(response.body.error).toBe("Invalid encrypted factor envelope");
    expect(prisma.factor.create).not.toHaveBeenCalled();
  });

  it("issues a user-bound ZKPass enrollment challenge that can be used once", async () => {
    const challenge = await enrollmentChallenge();
    const payload = {
      uid: challenge.uid,
      commitment: "123",
      circuitVersion: "v1.0.0",
      enrollmentId: challenge.enrollmentId,
      proof: challenge.proof,
      credentialEnvelope: encryptedEnvelope,
    };

    const enrolled = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({ ...payload, walletProofToken: await walletProof("enroll") });
    const replayed = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({ ...payload, walletProofToken: await walletProof("enroll") });

    expect(enrolled.status).toBe(201);
    expect(replayed.status).toBe(410);
    expect(verifyZKPassProof).toHaveBeenCalledWith(challenge.proof, challenge.uid, challenge.nonce, "123");
  });

  it("persists the configured chain ID on a first wallet binding", async () => {
    chainMode.chainId = 84532;
    const response = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
        ...(await enrollmentChallenge()).enrollment,
      });

    expect(response.status).toBe(201);
    expect(binding).toMatchObject({ chainId: 84532 });
  });

  it("rejects a later factor enrollment signed by another wallet", async () => {
    binding = { id: "binding-1", userId: "user-1", address, chainId: 300, status: "active" };
    const response = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll", otherAddress),
        ...(await enrollmentChallenge()).enrollment,
      });
    expect(response.status).toBe(409);
    expect(prisma.factor.create).not.toHaveBeenCalled();
  });

  it("rejects enrollment when the existing wallet binding is on another chain", async () => {
    binding = { id: "binding-1", userId: "user-1", address, chainId: 84532, status: "active" };

    const response = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
        ...(await enrollmentChallenge()).enrollment,
      });

    expect(response.status).toBe(409);
    expect(prisma.factor.create).not.toHaveBeenCalled();
  });

  it("requires a revoke-scoped wallet proof before revoking one factor", async () => {
    binding = { id: "binding-1", userId: "user-1", address, chainId: 300, status: "active" };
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
    expect(prisma.factorCredentialEnvelope.deleteMany).toHaveBeenCalledWith({
      where: { factorId: "factor-1" },
    });
  });

  it.each([
    { label: "cleans after grace period expires", offsetMs: -1_000, factorId: "550e8400-e29b-41d4-a716-446655440011", expectedStatus: 200, shouldUpdate: true },
    { label: "rejects while grace period is active", offsetMs: 60_000, factorId: "550e8400-e29b-41d4-a716-446655440012", expectedStatus: 409, shouldUpdate: false },
  ])("previous zkAuth root cleanup: $label", async ({ offsetMs, factorId, expectedStatus, shouldUpdate }) => {
    binding = { id: "binding-1", userId: "user-1", address, chainId: 300, status: "active" };
    const factor = {
      id: factorId,
      userId: "user-1",
      type: "zk_totp",
      status: "active",
      walletBindingId: binding.id,
      zkAuthPreviousRoot: "123",
      zkAuthPreviousValidUntil: new Date(Date.now() + offsetMs),
    };
    (prisma.factor.findUnique as any).mockResolvedValue(factor);
    if (shouldUpdate) {
      (prisma.factor.updateMany as any).mockResolvedValue({ count: 1 });
    }

    const response = await request(app)
      .post("/v1/factors/zkauth/rotation/cleanup")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        factorId: factor.id,
        walletProofToken: await walletProof("rotate"),
      });

    expect(response.status).toBe(expectedStatus);
    if (shouldUpdate) {
      expect(response.body).toEqual({ status: "previous_root_cleaned", factorId });
      expect(prisma.factor.updateMany).toHaveBeenCalledWith(expect.objectContaining({
        where: expect.objectContaining({ id: factorId, zkAuthPreviousRoot: "123" }),
        data: expect.objectContaining({
          zkAuthPreviousRoot: null,
          zkAuthPreviousValidUntil: null,
        }),
      }));
    } else {
      expect(prisma.factor.updateMany).not.toHaveBeenCalled();
    }
  });

  // Mirror of the login-flow regression in zk-routes.test.ts: the authenticated
  // rotation route must refuse a new root that is not authorized by a proof over
  // the currently enrolled epoch, otherwise a session holder could silently
  // replace the factor with a tree of their own.
  it("rejects an authenticated rotation whose continuity proof is over another root", async () => {
    const factorId = "550e8400-e29b-41d4-a716-446655440013";
    binding = { id: "binding-1", userId: "user-1", address, chainId: 300, status: "active" };
    const baseStep = Math.floor(Date.now() / 30_000) - 256;
    const factor = {
      id: factorId,
      userId: "user-1",
      type: "zk_totp",
      status: "active",
      walletBindingId: binding.id,
      walletBinding: binding,
      merkleRoot: "enrolled-root",
      zkAuthBaseStep: baseStep,
      zkAuthEpoch: 0,
      zkAuthPayloadVersion: 2,
      credentialEnvelope: encryptedEnvelope,
    };
    (prisma.factor.findUnique as any).mockResolvedValue(factor);
    (prisma.factor.findFirst as any).mockResolvedValue(factor);

    const prepared = await request(app)
      .post("/v1/factors/zkauth/rotation/prepare")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({ factorId, walletProofToken: await walletProof("rotate") });

    expect(prepared.status).toBe(200);
    expect(prepared.body.mode).toBe("rotate");
    expect(prepared.body.continuityMode).toBe("sampled");

    const forged = (root: string, timestep: number) => ({
      pi_a: ["1", "2"],
      pi_b: [["1", "2"], ["3", "4"]],
      pi_c: ["5", "6"],
      pub_signals: ["nullifier", root, String(timestep), prepared.body.nonce],
    });

    const response = await request(app)
      .post("/v1/factors/zkauth/rotation/submit")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        factorId,
        rotationChallengeId: prepared.body.rotationChallengeId,
        newRoot: "attacker-root",
        newBaseStep: prepared.body.nextBaseStep,
        newEpoch: prepared.body.nextEpoch,
        timestep: prepared.body.timestep,
        proof: forged("attacker-root", prepared.body.timestep),
        continuityProof: forged("attacker-root", prepared.body.continuityStep),
        credentialEnvelope: encryptedEnvelope,
      });

    expect(response.status).toBe(401);
    expect(response.body.error?.code ?? response.body.code).toBe("FACTOR_009");
    expect(prisma.factor.updateMany).not.toHaveBeenCalled();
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

  it("does not expose retired legacy TOTP enrollment", async () => {
    (prisma.user.findUnique as any).mockResolvedValue({
      id: "user-1",
      email: "user@example.com",
    });

    const response = await request(app)
      .post("/v1/factors/totp/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .send({ label: "legacy" });

    expect(response.status).toBe(404);
  });

  it("does not report legacy or unbound factors as required MFA", async () => {
    (prisma.factor.findMany as any).mockResolvedValue([
      { id: "legacy", type: "totp", status: "active", walletBindingId: null, label: null, createdAt: new Date() },
      { id: "unbound", type: "zk_passwordless", status: "active", walletBindingId: null, label: null, createdAt: new Date() },
    ]);

    const response = await request(app)
      .get("/v1/factors")
      .set("Authorization", `Bearer ${accessToken}`);

    expect(response.status).toBe(200);
    expect(response.body.mfaRequired).toBe(false);
  });

  it("confirms strict ZKPass enrollment against the bound wallet without a server registration write", async () => {
    chainMode.enabled = true;
    chainMode.strict = true;
    chainMode.realProofs = true;
    const txHash = `0x${"1".repeat(64)}`;
    const enrollment = await enrollmentChallenge();
    (chainClient.commitmentRegistry.verify as any).mockResolvedValue(true);
    (chainClient.waitForTx as any).mockResolvedValue({
      status: "success",
      from: address,
      to: chainClient.registryAddresses.commitment,
      input: zkpassRegistrationInput(123, enrollment.uid),
    });

    const response = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
        ...enrollment.enrollment,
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
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
        ...(await enrollmentChallenge()).enrollment,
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
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
        ...(await enrollmentChallenge()).enrollment,
        chainTxHash: txHash,
      });

    expect(response.status).toBe(409);
    expect(chainClient.waitForTx).toHaveBeenCalledWith(txHash);
  });

  it("rejects strict ZKPass enrollment when the receipt calldata is unrelated", async () => {
    chainMode.enabled = true;
    chainMode.strict = true;
    chainMode.realProofs = true;
    const txHash = `0x${"5".repeat(64)}`;
    (chainClient.commitmentRegistry.verify as any).mockResolvedValue(true);
    (chainClient.waitForTx as any).mockResolvedValue({
      status: "success",
      from: address,
      to: chainClient.registryAddresses.commitment,
      input: "0xdeadbeef",
    });

    const response = await request(app)
      .post("/v1/factors/zkpass/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        commitment: "123",
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
        ...(await enrollmentChallenge()).enrollment,
        chainTxHash: txHash,
      });

    expect(response.status).toBe(409);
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
      input: zkauthRegistrationInput(),
    });

    const response = await request(app)
      .post("/v1/factors/zkauth/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        merkleRoot: "456",
        baseStep: Math.floor(Date.now() / 30_000),
        payloadVersion: 2,
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
        credentialEnvelope: encryptedEnvelope,
        chainTxHash: txHash,
      });

    expect(response.status).toBe(201);
    expect(chainClient.merkleRootRegistry.verifyActiveRoot).toHaveBeenCalledOnce();
    expect(chainClient.merkleRootRegistry.verifyActiveRoot).toHaveBeenCalledWith("456", address);
  });

  it("rejects strict zkAuth enrollment when the receipt calldata is unrelated", async () => {
    chainMode.enabled = true;
    chainMode.strict = true;
    const txHash = `0x${"6".repeat(64)}`;
    (chainClient.merkleRootRegistry.verifyActiveRoot as any).mockResolvedValue(true);
    (chainClient.waitForTx as any).mockResolvedValue({
      status: "success",
      from: address,
      to: chainClient.registryAddresses.merkleRoot,
      input: "0xdeadbeef",
    });

    const response = await request(app)
      .post("/v1/factors/zkauth/enroll")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({
        merkleRoot: "456",
        baseStep: Math.floor(Date.now() / 30_000),
        payloadVersion: 2,
        circuitVersion: "v1.0.0",
        walletProofToken: await walletProof("enroll"),
        credentialEnvelope: encryptedEnvelope,
        chainTxHash: txHash,
      });

    expect(response.status).toBe(409);
  });

  it("revokes the selected factor under the same bound wallet identity in strict mode", async () => {
    chainMode.enabled = true;
    chainMode.strict = true;
    binding = { id: "binding-1", userId: "user-1", address, chainId: 300, status: "active" };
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
