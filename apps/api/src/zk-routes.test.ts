import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./db/prisma.js", () => {
  const prisma = {
    $transaction: vi.fn(async (callback: (tx: typeof prisma) => unknown) => callback(prisma)),
    user: { findUnique: vi.fn(), update: vi.fn() },
    factor: { findUnique: vi.fn(), findFirst: vi.fn(), update: vi.fn(), updateMany: vi.fn(), findMany: vi.fn() },
    session: { create: vi.fn(), findFirst: vi.fn(), updateMany: vi.fn() },
    mfaChallenge: { create: vi.fn(), findUnique: vi.fn(), updateMany: vi.fn() },
    authEvent: { create: vi.fn(), updateMany: vi.fn(async () => ({ count: 1 })), update: vi.fn(), findMany: vi.fn(), findUnique: vi.fn(), count: vi.fn(), groupBy: vi.fn() },
    auditAnchor: { create: vi.fn(), upsert: vi.fn() },
    contractState: { findMany: vi.fn() },
    walletBinding: { findUnique: vi.fn() },
    factorCredentialEnvelope: { findUnique: vi.fn(), upsert: vi.fn(), deleteMany: vi.fn() },
    recoveryCode: { createMany: vi.fn(), findMany: vi.fn(), update: vi.fn() },
    credential: { findFirst: vi.fn() },
  };
  return { prisma };
});

vi.mock("./zkp/passwordless.js", async (importOriginal) => ({
  ...(await importOriginal()),
  verifyZKPassProof: vi.fn(async () => true),
}));

vi.mock("./zkp/zkauth-proof.js", () => ({
  normalizeZkAuthPublicSignals: (signals: string[]) =>
    signals.length === 4
      ? {
          proofBinding: signals[0],
          root: signals[1],
          timestep: signals[2],
          nonce: signals[3],
          snarkSignals: signals,
        }
      : null,
  // Root-aware so a proof taken against the wrong root cannot pass verification
  // just because the stub is permissive.
  verifyZkAuthGroth16Proof: vi.fn(
    async (
      proof: { pub_signals: string[] },
      expectedRoot: string,
      expectedTimestep: number,
      expectedNonce: string
    ) =>
      proof.pub_signals[1] === expectedRoot &&
      proof.pub_signals[2] === String(expectedTimestep) &&
      proof.pub_signals[3] === expectedNonce
  ),
}));

vi.mock("./config.js", () => ({
  config: {
    webOrigin: "http://localhost:5173",
    isDev: true,
    jwtSecret: "test-jwt-secret",
    refreshJwtSecret: "test-refresh-secret",
    jwtExpiresIn: "15m",
    refreshExpiresIn: "30d",
    appEncryptionKey: "test-key-32-bytes-long-for-testing!",
    issuerName: "Test MFA",
    chainId: 300,
    hasChainConfig: false,
    get allowDevStubs() {
      return this.isDev && !this.isRealZkPassProofMode;
    },
    get isStrictBlockchainMode() {
      return false;
    },
    get zkpassProofMode() {
      return "stub";
    },
    get isRealZkPassProofMode() {
      return this.zkpassProofMode === "real";
    },
  },
}));

vi.mock("./modules/chain/client.js", () => ({
  chainClient: {
    get enabled() {
      return false;
    },
    commitmentRegistry: {
      verify: vi.fn(async () => null),
      revoke: vi.fn(),
    },
    merkleRootRegistry: {
      verifyActiveRoot: vi.fn(async () => null),
      revokeRoot: vi.fn(),
    },
    auditTrail: { anchorEvent: vi.fn(async () => null) },
  },
}));

import request from "supertest";
import { createApp } from "./app.js";
import { prisma } from "./db/prisma.js";
import { hashPassword, sha256Hex } from "./security.js";
import { getStore } from "./store.js";
import { mintWalletProof, verifyWalletProof, walletProofStoreKey } from "./wallet-tokens.js";
import { verifyZKPassProof } from "./zkp/passwordless.js";
import { verifyZkAuthGroth16Proof } from "./zkp/zkauth-proof.js";
import { chainClient } from "./modules/chain/client.js";

const challengeId = "550e8400-e29b-41d4-a716-446655440001";
const zkpassFactorId = "550e8400-e29b-41d4-a716-446655440002";
const zkauthFactorId = "550e8400-e29b-41d4-a716-446655440003";
const secondZkpassFactorId = "550e8400-e29b-41d4-a716-446655440004";
const secondZkauthFactorId = "550e8400-e29b-41d4-a716-446655440005";
const userAgent = "independent-zk-factor-test";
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

const proof = {
  pi_a: ["1", "2"] as [string, string],
  pi_b: [["1", "2"], ["3", "4"]] as [[string, string], [string, string]],
  pi_c: ["1", "2"] as [string, string],
  pub_signals: ["1"],
};

describe("independent ZK factor completion", () => {
  let app: ReturnType<typeof createApp>;
  let challenge: Record<string, any>;
  let factors: Record<string, any>;
  let user: Record<string, any>;
  let binding: Record<string, any>;

  beforeEach(async () => {
    vi.clearAllMocks();
    (chainClient.commitmentRegistry.verify as any).mockResolvedValue(null);
    (chainClient.merkleRootRegistry.verifyActiveRoot as any).mockResolvedValue(null);
    await Promise.all([
      getStore().del(`zkpass:challenge:${challengeId}`),
      getStore().del(`zkauth:challenge:${challengeId}`),
      // Per-factor and deliberately long-lived in production, so it has to be
      // cleared here or failed-rotation cases leak a 429 into later tests.
      getStore().del(`zkauth:rotation:denied:${zkauthFactorId}`),
      // The used-code replay guard outlives a single test; clear the steps a
      // test could plausibly submit around "now" or one successful login
      // poisons every later verify in the same 30-second window.
      ...Array.from({ length: 9 }, (_, i) =>
        getStore().del(`zkauth:used:${zkauthFactorId}:7:${Math.floor(Date.now() / 30_000) - 4 + i}`)
      ),
    ]);

    const passwordHash = await hashPassword("SecurePass123");
    user = {
      id: "user-1",
      email: "user@example.com",
      displayName: "User",
      roles: ["member"],
      createdAt: new Date("2026-01-01T00:00:00.000Z"),
      lastLoginAt: null,
      credentials: [{ type: "password", passwordHash }],
    };
    binding = {
      id: "binding-1",
      userId: user.id,
      address: "0x1111111111111111111111111111111111111111",
      chainId: 300,
      status: "active",
    };
    factors = {
      [zkpassFactorId]: {
        id: zkpassFactorId,
        userId: user.id,
        type: "zk_passwordless",
        status: "active",
        label: "ZKPass",
        zkPassUid: "550e8400-e29b-41d4-a716-446655440099",
        commitment: "123",
        credentialEnvelope: encryptedEnvelope,
        walletBindingId: binding.id,
        walletBinding: binding,
        createdAt: new Date(),
      },
      [zkauthFactorId]: {
        id: zkauthFactorId,
        userId: user.id,
        type: "zk_totp",
        status: "active",
        label: "zkAuth-300",
        merkleRoot: "7",
        zkAuthBaseStep: Math.floor(Date.now() / 30_000) - 1,
        zkAuthEpoch: 0,
        zkAuthPayloadVersion: 2,
        zkAuthPreviousRoot: null,
        zkAuthPreviousValidUntil: null,
        credentialEnvelope: encryptedEnvelope,
        walletBindingId: binding.id,
        walletBinding: binding,
        createdAt: new Date(),
      },
    };
    challenge = {
      id: challengeId,
      userId: user.id,
      status: "pending",
      attempts: 0,
      ipHash: sha256Hex("::ffff:127.0.0.1"),
      userAgentHash: sha256Hex(userAgent),
      expiresAt: new Date(Date.now() + 60_000),
    };

    (prisma.user.findUnique as any).mockImplementation(async () => ({
      ...user,
      factors: Object.values(factors),
    }));
    (prisma.user.update as any).mockResolvedValue({});
    (prisma.factor.findFirst as any).mockImplementation(async ({ where }: any) =>
      Object.values(factors).find((factor: any) =>
        (!where.id || factor.id === where.id) &&
        (!where.userId || factor.userId === where.userId) &&
        (!where.type || factor.type === where.type) &&
        (!where.status || factor.status === where.status)
      ) ?? null
    );
    (prisma.factor.findUnique as any).mockImplementation(async ({ where }: any) => factors[where.id] ?? null);
    (prisma.factorCredentialEnvelope.findUnique as any).mockImplementation(async ({ where }: any) =>
      factors[where.factorId]?.credentialEnvelope ?? null
    );
    (prisma.walletBinding.findUnique as any).mockImplementation(async ({ where }: any) =>
      where.id === binding.id ? binding : null
    );
    (prisma.factor.update as any).mockResolvedValue({});
    (prisma.factor.updateMany as any).mockImplementation(async ({ where, data }: any) => {
      const factor = factors[where.id];
      if (!factor || factor.merkleRoot !== where.merkleRoot) return { count: 0 };
      Object.assign(factor, data);
      return { count: 1 };
    });
    (prisma.factorCredentialEnvelope.upsert as any).mockImplementation(async ({ where, update }: any) => {
      if (factors[where.factorId]) factors[where.factorId].credentialEnvelope = update;
      return {};
    });
    (prisma.mfaChallenge.create as any).mockImplementation(async ({ data }: any) => ({ ...challenge, ...data }));
    (prisma.mfaChallenge.findUnique as any).mockImplementation(async () => challenge);
    (prisma.mfaChallenge.updateMany as any).mockImplementation(async ({ data }: any) => {
      if (data.status) challenge.status = data.status;
      if (data.attempts?.increment) challenge.attempts += data.attempts.increment;
      return { count: challenge.status === "pending" || data.status === "verified" ? 1 : 0 };
    });
    (prisma.session.create as any).mockResolvedValue({});
    (prisma.session.findFirst as any).mockResolvedValue({
      id: "session-1",
      userId: user.id,
      revokedAt: null,
      expiresAt: new Date(Date.now() + 60_000),
    });
    (prisma.authEvent.create as any).mockResolvedValue({ id: "event-1" });
    (prisma.authEvent.update as any).mockResolvedValue({});
    (prisma.auditAnchor.upsert as any).mockResolvedValue({});
    app = createApp();
  });

  async function passwordLogin() {
    const response = await request(app)
      .post("/v1/auth/login")
      .set("User-Agent", userAgent)
      .send({ email: user.email, password: "SecurePass123" });

    expect(response.status).toBe(200);
    expect(response.body).toMatchObject({
      status: "requires_mfa",
      challengeId,
      walletChainId: 300,
      factors: [
        { id: zkpassFactorId, type: "zk_passwordless", status: "active" },
        { id: zkauthFactorId, type: "zk_totp", status: "active" },
      ],
    });
    return response;
  }

  async function loginWalletProof() {
    const token = mintWalletProof({
      purpose: "login",
      userId: user.id,
      address: binding.address,
      challengeId: "550e8400-e29b-41d4-a716-446655440010",
      mfaChallengeId: challengeId,
      ipHash: sha256Hex("::ffff:127.0.0.1"),
      userAgentHash: sha256Hex(userAgent),
    });
    const payload = verifyWalletProof(token, "login");
    await getStore().set(walletProofStoreKey(payload.jti), "1", 60_000);
    return token;
  }

  async function issueZkpassChallenge() {
    await passwordLogin();
    const response = await request(app)
      .post("/v1/zkpass/challenge")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkpassFactorId, walletProofToken: await loginWalletProof() });
    expect(response.status).toBe(200);
    expect(response.body).toMatchObject({
      uid: factors[zkpassFactorId].zkPassUid,
      commitment: "123",
      credentialEnvelope: encryptedEnvelope,
    });
    return response;
  }

  async function issueZkAuthChallenge() {
    await passwordLogin();
    const response = await request(app)
      .post("/v1/zkauth/challenge")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkauthFactorId, walletProofToken: await loginWalletProof() });
    expect(response.status).toBe(200);
    expect(response.body).toMatchObject({
      merkleRoot: "7",
      baseStep: factors[zkauthFactorId].zkAuthBaseStep,
      credentialEnvelope: encryptedEnvelope,
    });
    return response;
  }

  it("requires and consumes a login wallet proof before returning an encrypted factor envelope", async () => {
    await passwordLogin();
    const missing = await request(app)
      .post("/v1/zkpass/challenge")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkpassFactorId });
    expect(missing.status).toBe(422);

    const token = await loginWalletProof();
    const first = await request(app)
      .post("/v1/zkpass/challenge")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkpassFactorId, walletProofToken: token });
    const replay = await request(app)
      .post("/v1/zkpass/challenge")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkpassFactorId, walletProofToken: token });

    expect(first.status).toBe(200);
    expect(replay.status).toBe(401);
  });

  it("does not overwrite a ZKPass cache challenge from a different request context", async () => {
    const cacheKey = `zkpass:challenge:${challengeId}`;
    const cachedChallenge = JSON.stringify({ nonce: "existing", factorId: zkpassFactorId });
    await getStore().set(cacheKey, cachedChallenge);

    const response = await request(app)
      .post("/v1/zkpass/challenge")
      .set("User-Agent", "different-agent")
      .send({ challengeId, factorId: zkpassFactorId, walletProofToken: await loginWalletProof() });

    expect(response.status).toBe(403);
    expect(await getStore().get(cacheKey)).toBe(cachedChallenge);
  });

  it("rejects an expired zkAuth challenge before writing a cache entry", async () => {
    challenge.expiresAt = new Date(Date.now() - 1_000);

    const response = await request(app)
      .post("/v1/zkauth/challenge")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkauthFactorId, walletProofToken: await loginWalletProof() });

    expect(response.status).toBe(410);
    expect(await getStore().get(`zkauth:challenge:${challengeId}`)).toBeNull();
  });

  it("binds a ZKPass cache challenge to the factor selected at issuance", async () => {
    await issueZkpassChallenge();
    factors[secondZkpassFactorId] = {
      ...factors[zkpassFactorId],
      id: secondZkpassFactorId,
    };

    const response = await request(app)
      .post("/v1/zkpass/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: secondZkpassFactorId, proof });

    expect(response.status).toBe(403);
    expect(prisma.session.create).not.toHaveBeenCalled();
  });

  it("binds a zkAuth cache challenge to the factor selected at issuance", async () => {
    const issued = await issueZkAuthChallenge();
    factors[secondZkauthFactorId] = {
      ...factors[zkauthFactorId],
      id: secondZkauthFactorId,
    };
    const zkauthProof = {
      ...proof,
      pub_signals: ["11", "7", String(issued.body.timestep), issued.body.nonce],
    };

    const response = await request(app)
      .post("/v1/zkauth/verify")
      .set("User-Agent", userAgent)
      .send({
        challengeId,
        factorId: secondZkauthFactorId,
        timestep: issued.body.timestep,
        proof: zkauthProof,
      });

    expect(response.status).toBe(403);
    expect(prisma.session.create).not.toHaveBeenCalled();
  });

  it("authenticates with ZKPass alone when both active ZK factors are selectable", async () => {
    await issueZkpassChallenge();

    const response = await request(app)
      .post("/v1/zkpass/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkpassFactorId, proof });

    expect(response.status).toBe(200);
    expect(response.body.status).toBe("authenticated");
    expect(response.body.accessToken).toEqual(expect.any(String));
    expect(response.headers["set-cookie"]?.[0]).toContain("refreshToken=");
    expect(verifyZKPassProof).toHaveBeenCalledOnce();
    expect(verifyZkAuthGroth16Proof).not.toHaveBeenCalled();
    expect((prisma.session.create as any).mock.calls[0][0].data).toMatchObject({
      factorsUsed: 2,
      factorsRequired: 2,
    });
  });

  it("authenticates with zkAuth alone when both active ZK factors are selectable", async () => {
    const issued = await issueZkAuthChallenge();
    const zkauthProof = {
      ...proof,
      pub_signals: ["11", "7", String(issued.body.timestep), issued.body.nonce],
    };

    const response = await request(app)
      .post("/v1/zkauth/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkauthFactorId, timestep: issued.body.timestep, proof: zkauthProof });

    expect(response.status).toBe(200);
    expect(response.body.status).toBe("authenticated");
    expect(verifyZkAuthGroth16Proof).toHaveBeenCalledOnce();
    expect(verifyZKPassProof).not.toHaveBeenCalled();
  });

  it("anchors the login timestep window to the clock at submit, not the challenge snapshot", async () => {
    const issued = await issueZkAuthChallenge();
    expect(typeof issued.body.serverTime).toBe("string");

    // Three steps in the past can only drift further from "now", so this stays
    // deterministic even if a 30-second boundary passes mid-test.
    const tooFar = Math.floor(Date.now() / 30_000) - 3;
    const rejected = await request(app)
      .post("/v1/zkauth/verify")
      .set("User-Agent", userAgent)
      .send({
        challengeId,
        factorId: zkauthFactorId,
        timestep: tooFar,
        proof: { ...proof, pub_signals: ["11", "7", String(tooFar), issued.body.nonce] },
      });
    expect(rejected.status).toBe(401);
    expect(rejected.body.error?.code ?? rejected.body.code).toBe("FACTOR_005");
    expect(prisma.session.create).not.toHaveBeenCalled();

    // Two steps ahead was rejected by the old frozen challenge-time window; the
    // re-anchored window accepts it because freshness lives in the nonce.
    const skewed = Math.floor(Date.now() / 30_000) + 2;
    const accepted = await request(app)
      .post("/v1/zkauth/verify")
      .set("User-Agent", userAgent)
      .send({
        challengeId,
        factorId: zkauthFactorId,
        timestep: skewed,
        proof: { ...proof, pub_signals: ["11", "7", String(skewed), issued.body.nonce] },
      });
    expect(accepted.status).toBe(200);
    expect(accepted.body.status).toBe("authenticated");
  });

  it("accepts a rotation submitted two steps after its challenge was issued", async () => {
    factors[zkauthFactorId].zkAuthBaseStep = Math.floor(Date.now() / 30_000) - 256;
    await passwordLogin();
    const issued = await request(app)
      .post("/v1/zkauth/challenge")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkauthFactorId, walletProofToken: await loginWalletProof() });
    expect(issued.status).toBe(200);
    expect(issued.body.mode).toBe("rotate");
    expect(typeof issued.body.serverTime).toBe("string");

    const submitStep = Math.floor(Date.now() / 30_000) + 2;
    const rotated = await request(app)
      .post("/v1/zkauth/rotate-and-verify")
      .set("User-Agent", userAgent)
      .send({
        challengeId,
        factorId: zkauthFactorId,
        rotationChallengeId: issued.body.rotationChallengeId,
        newRoot: "8",
        newBaseStep: issued.body.nextBaseStep,
        newEpoch: issued.body.nextEpoch,
        timestep: submitStep,
        proof: { ...proof, pub_signals: ["11", "8", String(submitStep), issued.body.nonce] },
        continuityProof: { ...proof, pub_signals: ["11", "7", String(issued.body.continuityStep), issued.body.nonce] },
        credentialEnvelope: encryptedEnvelope,
      });

    expect(rotated.status).toBe(200);
    expect(rotated.body.status).toBe("authenticated");
    expect(factors[zkauthFactorId].merkleRoot).toBe("8");
  });

  it("rejects a rotation whose timestep has fallen outside the submit-time window", async () => {
    factors[zkauthFactorId].zkAuthBaseStep = Math.floor(Date.now() / 30_000) - 256;
    await passwordLogin();
    const issued = await request(app)
      .post("/v1/zkauth/challenge")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkauthFactorId, walletProofToken: await loginWalletProof() });
    expect(issued.status).toBe(200);

    const staleStep = Math.floor(Date.now() / 30_000) - 3;
    const rejected = await request(app)
      .post("/v1/zkauth/rotate-and-verify")
      .set("User-Agent", userAgent)
      .send({
        challengeId,
        factorId: zkauthFactorId,
        rotationChallengeId: issued.body.rotationChallengeId,
        newRoot: "8",
        newBaseStep: issued.body.nextBaseStep,
        newEpoch: issued.body.nextEpoch,
        timestep: staleStep,
        proof: { ...proof, pub_signals: ["11", "8", String(staleStep), issued.body.nonce] },
        continuityProof: { ...proof, pub_signals: ["11", "7", String(issued.body.continuityStep), issued.body.nonce] },
        credentialEnvelope: encryptedEnvelope,
      });

    expect(rejected.status).toBe(401);
    expect(rejected.body.error?.code ?? rejected.body.code).toBe("FACTOR_005");
    expect(factors[zkauthFactorId].merkleRoot).toBe("7");
    expect(prisma.session.create).not.toHaveBeenCalled();
  });

  it("rotates an expired zkAuth epoch before creating the login session and rejects replay", async () => {
    factors[zkauthFactorId].zkAuthBaseStep = Math.floor(Date.now() / 30_000) - 256;
    await passwordLogin();
    const issued = await request(app)
      .post("/v1/zkauth/challenge")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkauthFactorId, walletProofToken: await loginWalletProof() });

    expect(issued.status).toBe(200);
    expect(issued.body).toMatchObject({
      mode: "rotate",
      currentRoot: "7",
      currentEpoch: 0,
      nextEpoch: 1,
      payloadVersion: 2,
    });
    expect(prisma.session.create).not.toHaveBeenCalled();

    expect(issued.body.continuityMode).toBe("sampled");
    expect(issued.body.continuityStep).toBeGreaterThanOrEqual(factors[zkauthFactorId].zkAuthBaseStep);
    expect(issued.body.continuityStep).toBeLessThan(factors[zkauthFactorId].zkAuthBaseStep + 256);

    const rotationProof = {
      ...proof,
      pub_signals: ["11", "8", String(issued.body.timestep), issued.body.nonce],
    };
    const continuityProof = {
      ...proof,
      pub_signals: ["11", "7", String(issued.body.continuityStep), issued.body.nonce],
    };
    const body = {
      challengeId,
      factorId: zkauthFactorId,
      rotationChallengeId: issued.body.rotationChallengeId,
      newRoot: "8",
      newBaseStep: issued.body.nextBaseStep,
      newEpoch: issued.body.nextEpoch,
      timestep: issued.body.timestep,
      proof: rotationProof,
      continuityProof,
      credentialEnvelope: encryptedEnvelope,
    };

    const rotated = await request(app)
      .post("/v1/zkauth/rotate-and-verify")
      .set("User-Agent", userAgent)
      .send(body);
    const replay = await request(app)
      .post("/v1/zkauth/rotate-and-verify")
      .set("User-Agent", userAgent)
      .send(body);

    expect(rotated.status).toBe(200);
    expect(rotated.body.status).toBe("authenticated");
    expect(factors[zkauthFactorId]).toMatchObject({
      merkleRoot: "8",
      zkAuthEpoch: 1,
      zkAuthPreviousRoot: "7",
      // Legacy rows have no anchor; rotation adopts the pre-rotation root — the
      // last one the chain knows — exactly once. It must never become new-root.
      zkAuthAnchorRoot: "7",
    });
    expect(prisma.session.create).toHaveBeenCalledTimes(1);
    expect(replay.status).toBe(400);
  });

  it("fail-closes login on the enrollment anchor, not the rotated epoch root", async () => {
    factors[zkauthFactorId].zkAuthAnchorRoot = "9";
    const issued = await issueZkAuthChallenge();
    (chainClient.merkleRootRegistry.verifyActiveRoot as any).mockResolvedValue(false);

    const zkauthProof = {
      ...proof,
      pub_signals: ["11", "7", String(issued.body.timestep), issued.body.nonce],
    };
    const denied = await request(app)
      .post("/v1/zkauth/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkauthFactorId, timestep: issued.body.timestep, proof: zkauthProof });

    expect(denied.status).toBe(403);
    expect(denied.body.error?.code ?? denied.body.code).toBe("FACTOR_003");
    const rootsChecked = (chainClient.merkleRootRegistry.verifyActiveRoot as any).mock.calls
      .map((call: any[]) => call[0]);
    expect(rootsChecked).toContain("9");
    expect(rootsChecked).not.toContain("7");
    expect(prisma.session.create).not.toHaveBeenCalled();
  });

  it("refuses an expired legacy factor without spending the wallet signature", async () => {
    factors[zkauthFactorId].zkAuthPayloadVersion = 1;
    factors[zkauthFactorId].zkAuthBaseStep = Math.floor(Date.now() / 30_000) - 256;
    await passwordLogin();
    const walletProofToken = await loginWalletProof();

    const refused = await request(app)
      .post("/v1/zkauth/challenge")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkauthFactorId, walletProofToken });

    expect(refused.status).toBe(409);
    expect(refused.body.error?.code ?? refused.body.code).toBe("FACTOR_010");

    // The same signature must still work for the other factor, otherwise the
    // user has to re-sign just to switch away from a factor they cannot use.
    const zkpass = await request(app)
      .post("/v1/zkpass/challenge")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkpassFactorId, walletProofToken });

    expect(zkpass.status).toBe(200);
  });

  describe("rotation continuity proof", () => {
    async function expiredRotationChallenge() {
      factors[zkauthFactorId].zkAuthBaseStep = Math.floor(Date.now() / 30_000) - 256;
      await passwordLogin();
      const issued = await request(app)
        .post("/v1/zkauth/challenge")
        .set("User-Agent", userAgent)
        .send({ challengeId, factorId: zkauthFactorId, walletProofToken: await loginWalletProof() });
      expect(issued.body.mode).toBe("rotate");
      return issued;
    }

    function submissionFor(issued: request.Response, continuityPubSignals?: string[]) {
      const body: Record<string, unknown> = {
        challengeId,
        factorId: zkauthFactorId,
        rotationChallengeId: issued.body.rotationChallengeId,
        newRoot: "8",
        newBaseStep: issued.body.nextBaseStep,
        newEpoch: issued.body.nextEpoch,
        timestep: issued.body.timestep,
        proof: {
          ...proof,
          pub_signals: ["11", "8", String(issued.body.timestep), issued.body.nonce],
        },
        credentialEnvelope: encryptedEnvelope,
      };
      if (continuityPubSignals) {
        body.continuityProof = { ...proof, pub_signals: continuityPubSignals };
      }
      return body;
    }

    it("rejects a rotation whose newRoot is a non-canonical alias of a field element", async () => {
      const issued = await expiredRotationChallenge();
      const body = submissionFor(issued, [
        "11",
        "7",
        String(issued.body.continuityStep),
        issued.body.nonce,
      ]);
      // "08" reduces to the same field element as "8" inside snarkjs, but it is
      // a different STRING everywhere this API compares or stores roots — if it
      // slipped through, the factor's DB root could never be regenerated by the
      // browser again.
      body.newRoot = "08";
      (body.proof as { pub_signals: string[] }).pub_signals = [
        "11",
        "08",
        String(issued.body.timestep),
        issued.body.nonce,
      ];

      const response = await request(app)
        .post("/v1/zkauth/rotate-and-verify")
        .set("User-Agent", userAgent)
        .send(body);

      expect(response.status).toBe(422);
      expect(factors[zkauthFactorId].merkleRoot).toBe("7");
      expect(prisma.session.create).not.toHaveBeenCalled();
    });

    // The confirmed attack: password plus one phished SIWE signature, then a
    // self-generated tree. Without the continuity gate this issued a session and
    // overwrote the victim's root.
    it("rejects a rotation whose continuity proof is over an attacker-chosen root", async () => {
      const issued = await expiredRotationChallenge();

      const response = await request(app)
        .post("/v1/zkauth/rotate-and-verify")
        .set("User-Agent", userAgent)
        .send(submissionFor(issued, [
          "11",
          "6666666666",
          String(issued.body.continuityStep),
          issued.body.nonce,
        ]));

      expect(response.status).toBe(401);
      expect(response.body.error?.code ?? response.body.code).toBe("FACTOR_009");
      expect(factors[zkauthFactorId].merkleRoot).toBe("7");
      expect(prisma.session.create).not.toHaveBeenCalled();
    });

    it("rejects a rotation that carries no continuity proof at all", async () => {
      const issued = await expiredRotationChallenge();

      const response = await request(app)
        .post("/v1/zkauth/rotate-and-verify")
        .set("User-Agent", userAgent)
        .send(submissionFor(issued));

      expect(response.status).toBe(422);
      expect(factors[zkauthFactorId].merkleRoot).toBe("7");
      expect(prisma.session.create).not.toHaveBeenCalled();
    });

    it("rejects a continuity proof opened at a leaf the server did not sample", async () => {
      const issued = await expiredRotationChallenge();

      const response = await request(app)
        .post("/v1/zkauth/rotate-and-verify")
        .set("User-Agent", userAgent)
        .send(submissionFor(issued, [
          "11",
          "7",
          String(issued.body.continuityStep + 1),
          issued.body.nonce,
        ]));

      expect(response.status).toBe(401);
      expect(factors[zkauthFactorId].merkleRoot).toBe("7");
    });

    it("rejects a continuity proof bound to a stale nonce", async () => {
      const issued = await expiredRotationChallenge();

      const response = await request(app)
        .post("/v1/zkauth/rotate-and-verify")
        .set("User-Agent", userAgent)
        .send(submissionFor(issued, [
          "11",
          "7",
          String(issued.body.continuityStep),
          "9999999999",
        ]));

      expect(response.status).toBe(401);
      expect(factors[zkauthFactorId].merkleRoot).toBe("7");
    });

    it("throttles rotation challenges after repeated denials and clears on success", async () => {
      const forgedContinuity = (issued: request.Response) => [
        "11",
        "6666666666",
        String(issued.body.continuityStep),
        issued.body.nonce,
      ];

      for (let attempt = 0; attempt < 5; attempt += 1) {
        // A real attacker starts a fresh login each round, so the MFA attempt
        // budget resets; the per-factor denial counter is what must not.
        challenge.attempts = 0;
        challenge.status = "pending";
        const issued = await expiredRotationChallenge();
        const denied = await request(app)
          .post("/v1/zkauth/rotate-and-verify")
          .set("User-Agent", userAgent)
          .send(submissionFor(issued, forgedContinuity(issued)));
        expect(denied.status).toBe(401);
      }

      challenge.attempts = 0;
      challenge.status = "pending";
      await passwordLogin();
      const throttled = await request(app)
        .post("/v1/zkauth/challenge")
        .set("User-Agent", userAgent)
        .send({ challengeId, factorId: zkauthFactorId, walletProofToken: await loginWalletProof() });

      expect(throttled.status).toBe(429);
      expect(throttled.body.error?.code ?? throttled.body.code).toBe("RATE_001");

      // A genuine rotation resets the budget rather than leaving the factor
      // locked out for the rest of the window.
      await getStore().del(`zkauth:rotation:denied:${zkauthFactorId}`);
      challenge.attempts = 0;
      challenge.status = "pending";
      const issued = await expiredRotationChallenge();
      const accepted = await request(app)
        .post("/v1/zkauth/rotate-and-verify")
        .set("User-Agent", userAgent)
        .send(submissionFor(issued, [
          "11",
          "7",
          String(issued.body.continuityStep),
          issued.body.nonce,
        ]));

      expect(accepted.status).toBe(200);
      expect(await getStore().get(`zkauth:rotation:denied:${zkauthFactorId}`)).toBeNull();
    });

    it("records a rotation denial without any proof or envelope material", async () => {
      const issued = await expiredRotationChallenge();
      (prisma.authEvent.create as any).mockClear();

      await request(app)
        .post("/v1/zkauth/rotate-and-verify")
        .set("User-Agent", userAgent)
        .send(submissionFor(issued, [
          "11",
          "6666666666",
          String(issued.body.continuityStep),
          issued.body.nonce,
        ]));

      const denial = (prisma.authEvent.create as any).mock.calls
        .map((call: any[]) => call[0]?.data)
        .find((data: any) => data?.eventType === "zkauth.rotation.denied");

      expect(denial).toBeDefined();
      expect(denial.reason).toBe("FACTOR_009");
      expect(denial.merkleRoot).toBe("7");
      const serialised = JSON.stringify(denial);
      expect(serialised).not.toContain("6666666666");
      expect(serialised).not.toContain("pub_signals");
      expect(serialised).not.toContain(encryptedEnvelope.ciphertext);
    });

    it("never verifies the new-epoch proof when continuity fails", async () => {
      const issued = await expiredRotationChallenge();
      vi.mocked(verifyZkAuthGroth16Proof).mockClear();

      await request(app)
        .post("/v1/zkauth/rotate-and-verify")
        .set("User-Agent", userAgent)
        .send(submissionFor(issued, [
          "11",
          "6666666666",
          String(issued.body.continuityStep),
          issued.body.nonce,
        ]));

      const verifiedRoots = vi.mocked(verifyZkAuthGroth16Proof).mock.calls.map((call) => call[1]);
      expect(verifiedRoots).not.toContain("8");
    });
  });

  it.each([
    { label: "accepts during grace period", offsetMs: 60_000, expectedStatus: 200, sessionCreated: true },
    { label: "rejects after grace period", offsetMs: -1, expectedStatus: 403, sessionCreated: false },
  ])("previous-root proof: $label", async ({ offsetMs, expectedStatus, sessionCreated }) => {
    const issued = await issueZkAuthChallenge();
    factors[zkauthFactorId] = {
      ...factors[zkauthFactorId],
      merkleRoot: "8",
      zkAuthEpoch: 1,
      zkAuthPreviousRoot: "7",
      zkAuthPreviousValidUntil: new Date(Date.now() + offsetMs),
    };
    const oldRootProof = {
      ...proof,
      pub_signals: ["11", "7", String(issued.body.timestep), issued.body.nonce],
    };

    const response = await request(app)
      .post("/v1/zkauth/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkauthFactorId, timestep: issued.body.timestep, proof: oldRootProof });

    expect(response.status).toBe(expectedStatus);
    if (sessionCreated) {
      expect(prisma.session.create).toHaveBeenCalledOnce();
    } else {
      expect(prisma.session.create).not.toHaveBeenCalled();
    }
  });

  it("rejects a selected factor owned by another user", async () => {
    await issueZkpassChallenge();
    factors[zkpassFactorId] = { ...factors[zkpassFactorId], userId: "user-2" };

    const response = await request(app)
      .post("/v1/zkpass/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkpassFactorId, proof });

    expect(response.status).toBe(403);
  });

  it("rejects an inactive selected factor", async () => {
    await issueZkpassChallenge();
    factors[zkpassFactorId] = { ...factors[zkpassFactorId], status: "revoked" };

    const response = await request(app)
      .post("/v1/zkpass/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkpassFactorId, proof });

    expect(response.status).toBe(400);
  });

  it("rejects a selected ZKPass factor revoked on-chain", async () => {
    await issueZkpassChallenge();
    (chainClient.commitmentRegistry.verify as any).mockResolvedValue(false);

    const response = await request(app)
      .post("/v1/zkpass/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkpassFactorId, proof });

    expect(response.status).toBe(403);
    expect(prisma.session.create).not.toHaveBeenCalled();
  });

  it("rejects completion when the selected ZK factor loses its wallet binding", async () => {
    await issueZkpassChallenge();
    factors[zkpassFactorId] = { ...factors[zkpassFactorId], walletBindingId: null };

    const response = await request(app)
      .post("/v1/zkpass/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkpassFactorId, proof });

    expect(response.status).toBe(403);
    expect(prisma.session.create).not.toHaveBeenCalled();
  });

  it("rejects completion when the selected ZK factor binding is on another chain", async () => {
    await issueZkpassChallenge();
    binding.chainId = 84532;

    const response = await request(app)
      .post("/v1/zkpass/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkpassFactorId, proof });

    expect(response.status).toBe(403);
    expect(prisma.session.create).not.toHaveBeenCalled();
  });

  it("rejects a ZKPass proof when the wallet revokes its commitment before challenge completion", async () => {
    await issueZkpassChallenge();
    let chainReads = 0;
    (chainClient.commitmentRegistry.verify as any).mockImplementation(async () =>
      ++chainReads === 1 ? null : false
    );

    const response = await request(app)
      .post("/v1/zkpass/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkpassFactorId, proof });

    expect(response.status).toBe(403);
    expect(prisma.session.create).not.toHaveBeenCalled();
  });

  it("expires a password challenge before it can create a session", async () => {
    await issueZkpassChallenge();
    challenge.expiresAt = new Date(Date.now() - 1_000);

    const response = await request(app)
      .post("/v1/zkpass/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkpassFactorId, proof });

    expect(response.status).toBe(410);
    expect(prisma.session.create).not.toHaveBeenCalled();
  });

  it("rejects a proof replayed from a different request context", async () => {
    await issueZkpassChallenge();

    const response = await request(app)
      .post("/v1/zkpass/verify")
      .set("User-Agent", "different-agent")
      .send({ challengeId, factorId: zkpassFactorId, proof });

    expect(response.status).toBe(403);
    expect(prisma.session.create).not.toHaveBeenCalled();
  });

  it("consumes a completed challenge so the selected proof cannot create a second session", async () => {
    await issueZkpassChallenge();
    const body = { challengeId, factorId: zkpassFactorId, proof };

    const first = await request(app).post("/v1/zkpass/verify").set("User-Agent", userAgent).send(body);
    const replay = await request(app).post("/v1/zkpass/verify").set("User-Agent", userAgent).send(body);

    expect(first.status).toBe(200);
    expect(replay.status).toBe(400);
    expect(prisma.session.create).toHaveBeenCalledTimes(1);
  });

  it("refuses to mint a second session from the same authenticator code under a fresh challenge", async () => {
    const issued = await issueZkAuthChallenge();
    const zkauthProof = {
      ...proof,
      pub_signals: ["11", "7", String(issued.body.timestep), issued.body.nonce],
    };
    const first = await request(app)
      .post("/v1/zkauth/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkauthFactorId, timestep: issued.body.timestep, proof: zkauthProof });
    expect(first.status).toBe(200);

    // A brand-new password challenge and a fresh nonce — everything is valid
    // except that this exact code window already completed a login.
    challenge.status = "pending";
    challenge.attempts = 0;
    const second = await issueZkAuthChallenge();
    const replayProof = {
      ...proof,
      pub_signals: ["11", "7", String(issued.body.timestep), second.body.nonce],
    };
    const replay = await request(app)
      .post("/v1/zkauth/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId, factorId: zkauthFactorId, timestep: issued.body.timestep, proof: replayProof });

    expect(replay.status).toBe(401);
    expect(replay.body.error?.code ?? replay.body.code).toBe("FACTOR_005");
    expect(prisma.session.create).toHaveBeenCalledTimes(1);
  });
});
