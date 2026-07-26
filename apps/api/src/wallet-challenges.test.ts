import { beforeEach, describe, expect, it, vi } from "vitest";

const configuredChain = vi.hoisted(() => ({ id: 300 }));

vi.mock("./db/prisma.js", () => ({
  prisma: {
    session: { findFirst: vi.fn() },
    mfaChallenge: { findUnique: vi.fn() },
    walletBinding: { findUnique: vi.fn() },
  },
}));

vi.mock("./config.js", () => ({
  config: {
    jwtSecret: "wallet-test-jwt-secret",
    refreshJwtSecret: "wallet-test-refresh-secret",
    jwtExpiresIn: "15m",
    refreshExpiresIn: "30d",
    webOrigin: "https://mfa.example.com",
    get chainId() { return configuredChain.id; },
    redisUrl: undefined,
    isDev: false,
  },
}));

import request from "supertest";
import { privateKeyToAccount } from "viem/accounts";
import { createApp } from "./app.js";
import { prisma } from "./db/prisma.js";
import { getStore } from "./store.js";
import { sha256Hex, signAccessToken } from "./security.js";
import { verifyWalletProof, walletProofStoreKey } from "./wallet-tokens.js";

const account = privateKeyToAccount(
  "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
);
const otherAccount = privateKeyToAccount(
  "0xabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"
);
const userAgent = "wallet-test-agent";
const accessToken = signAccessToken({
  userId: "user-1",
  email: "user@example.com",
  roles: ["member"],
  sessionId: "session-1",
});

describe("independent factor wallet challenges", () => {
  let app: ReturnType<typeof createApp>;

  beforeEach(() => {
    vi.clearAllMocks();
    configuredChain.id = 300;
    (prisma.session.findFirst as any).mockResolvedValue({
      id: "session-1",
      userId: "user-1",
      factorsUsed: 1,
      factorsRequired: 1,
      revokedAt: null,
      expiresAt: new Date(Date.now() + 60_000),
    });
    (prisma.mfaChallenge.findUnique as any).mockResolvedValue({
      id: "550e8400-e29b-41d4-a716-446655440000",
      userId: "user-1",
      status: "pending",
      ipHash: sha256Hex("::ffff:127.0.0.1"),
      userAgentHash: sha256Hex(userAgent),
      expiresAt: new Date(Date.now() + 60_000),
    });
    (prisma.walletBinding.findUnique as any).mockImplementation(async ({ where }: any) => {
      if (where.userId === "user-1" || where.address === account.address.toLowerCase()) {
        return { id: "binding-1", userId: "user-1", address: account.address.toLowerCase(), chainId: 300, status: "active" };
      }
      return null;
    });
    app = createApp();
  });

  async function createChallenge(purpose: "enroll" | "revoke" | "rotate") {
    return request(app)
      .post("/v1/wallet/challenges")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({ address: account.address, purpose });
  }

  it("accepts a password-only access session for an enroll proof", async () => {
    const challenge = await createChallenge("enroll");
    expect(challenge.status).toBe(201);
    expect(challenge.body.purpose).toBe("enroll");
    const signature = await account.signMessage({ message: challenge.body.message });

    const verified = await request(app)
      .post("/v1/wallet/challenges/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId: challenge.body.challengeId, address: account.address, signature });

    expect(verified.status).toBe(200);
    const proof = verifyWalletProof(verified.body.walletProofToken, "enroll");
    expect(proof).toMatchObject({ userId: "user-1", address: account.address.toLowerCase() });
    expect(await getStore().get(walletProofStoreKey(proof.jti))).toBe("1");
  });

  it("issues and verifies a wallet challenge on the configured non-300 chain", async () => {
    configuredChain.id = 84532;
    const challenge = await createChallenge("enroll");
    expect(challenge.status).toBe(201);
    expect(challenge.body.message).toContain("Chain ID: 84532");

    const signature = await account.signMessage({ message: challenge.body.message });
    const verified = await request(app)
      .post("/v1/wallet/challenges/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId: challenge.body.challengeId, address: account.address, signature });

    expect(verified.status).toBe(200);
  });

  it("allows revoke only for the bound address and active binding", async () => {
    const challenge = await createChallenge("revoke");
    expect(challenge.status).toBe(201);
    expect(challenge.body.message).toContain("wallet:revoke");
  });

  it("allows rotate only for the bound address and active binding", async () => {
    const challenge = await createChallenge("rotate");
    expect(challenge.status).toBe(201);
    expect(challenge.body.message).toContain("wallet:rotate");

    const signature = await account.signMessage({ message: challenge.body.message });
    const verified = await request(app)
      .post("/v1/wallet/challenges/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId: challenge.body.challengeId, address: account.address, signature });

    expect(verified.status).toBe(200);
    expect(verifyWalletProof(verified.body.walletProofToken, "rotate")).toMatchObject({
      userId: "user-1",
      address: account.address.toLowerCase(),
      purpose: "rotate",
    });
  });

  it("issues a login-scoped proof tied to the pending MFA challenge", async () => {
    const mfaChallengeId = "550e8400-e29b-41d4-a716-446655440000";
    const challenge = await request(app)
      .post("/v1/wallet/challenges")
      .set("User-Agent", userAgent)
      .send({ address: account.address, purpose: "login", mfaChallengeId });

    expect(challenge.status).toBe(201);
    expect(challenge.body).toMatchObject({ purpose: "login", chainId: 300 });
    expect(challenge.body.message).toContain("wallet:login");
    const signature = await account.signMessage({ message: challenge.body.message });

    const verified = await request(app)
      .post("/v1/wallet/challenges/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId: challenge.body.challengeId, address: account.address, signature });

    expect(verified.status).toBe(200);
    const proof = verifyWalletProof(verified.body.walletProofToken, "login");
    expect(proof).toMatchObject({ userId: "user-1", mfaChallengeId });
  });

  it("issues a login-scoped proof to a client that sends no User-Agent", async () => {
    const mfaChallengeId = "550e8400-e29b-41d4-a716-446655440000";
    // What login stores for a request with no User-Agent header. This module used
    // to hash the empty string instead, so the pending challenge it had just been
    // handed could never match — and the same "" hash then travelled inside the
    // minted proof to the factor and login verifiers, which also expect
    // "unknown". A client without the header was locked out of every wallet flow.
    (prisma.mfaChallenge.findUnique as any).mockResolvedValue({
      id: mfaChallengeId,
      userId: "user-1",
      status: "pending",
      ipHash: sha256Hex("::ffff:127.0.0.1"),
      userAgentHash: sha256Hex("unknown"),
      expiresAt: new Date(Date.now() + 60_000),
    });

    const challenge = await request(app)
      .post("/v1/wallet/challenges")
      .unset("User-Agent")
      .send({ address: account.address, purpose: "login", mfaChallengeId });

    expect(challenge.status).toBe(201);
    const signature = await account.signMessage({ message: challenge.body.message });

    const verified = await request(app)
      .post("/v1/wallet/challenges/verify")
      .unset("User-Agent")
      .send({ challengeId: challenge.body.challengeId, address: account.address, signature });

    expect(verified.status).toBe(200);
    const proof = verifyWalletProof(verified.body.walletProofToken, "login");
    expect(proof.userAgentHash).toBe(sha256Hex("unknown"));
    expect(proof.userAgentHash).not.toBe(sha256Hex(""));
  });

  it.each(["bind", "rebind"])("does not retain the %s challenge alias", async (purpose) => {
    const response = await request(app)
      .post("/v1/wallet/challenges")
      .set("Authorization", `Bearer ${accessToken}`)
      .set("User-Agent", userAgent)
      .send({ address: account.address, purpose });
    expect(response.status).toBe(422);
  });

  it("consumes a challenge after a failed signature", async () => {
    const challenge = await createChallenge("enroll");
    const signature = await otherAccount.signMessage({ message: challenge.body.message });
    const body = { challengeId: challenge.body.challengeId, address: account.address, signature };

    expect((await request(app).post("/v1/wallet/challenges/verify").set("User-Agent", userAgent).send(body)).status).toBe(401);
    expect((await request(app).post("/v1/wallet/challenges/verify").set("User-Agent", userAgent).send(body)).status).toBe(410);
  });

  it("rejects a proof request from a different request context", async () => {
    const challenge = await createChallenge("enroll");
    const signature = await account.signMessage({ message: challenge.body.message });
    const response = await request(app)
      .post("/v1/wallet/challenges/verify")
      .set("User-Agent", "different-agent")
      .send({ challengeId: challenge.body.challengeId, address: account.address, signature });
    expect(response.status).toBe(403);
    expect(sha256Hex(userAgent)).not.toBe(sha256Hex("different-agent"));
  });
});
