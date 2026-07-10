import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./db/prisma.js", () => ({
  prisma: {
    session: { findFirst: vi.fn() },
    walletBinding: { findUnique: vi.fn() },
    mfaChallenge: { findUnique: vi.fn() },
  },
}));

vi.mock("./config.js", () => ({
  config: {
    jwtSecret: "wallet-test-jwt-secret",
    refreshJwtSecret: "wallet-test-refresh-secret",
    jwtExpiresIn: "15m",
    refreshExpiresIn: "30d",
    webOrigin: "https://mfa.example.com",
    chainId: 300,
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
import {
  mintRecoveryToken,
  mintWalletEnrollmentToken,
  verifyWalletEnrollmentToken,
  verifyRecoveryToken,
  verifyWalletProof,
  walletRecoveryStoreKey,
  walletEnrollmentStoreKey,
} from "./wallet-tokens.js";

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

async function createChallenge(
  app: ReturnType<typeof createApp>,
  purpose: "bind" | "login" | "rebind",
  extra: Record<string, unknown> = {}
) {
  return request(app)
    .post("/v1/wallet/challenges")
    .set("User-Agent", userAgent)
    .set("Authorization", `Bearer ${accessToken}`)
    .send({ address: account.address.toLowerCase(), purpose, ...extra });
}

describe("wallet challenges", () => {
  let app: ReturnType<typeof createApp>;

  beforeEach(() => {
    vi.clearAllMocks();
    (prisma.session.findFirst as any).mockResolvedValue({
      id: "session-1",
      userId: "user-1",
      revokedAt: null,
      expiresAt: new Date(Date.now() + 60_000),
    });
    (prisma.walletBinding.findUnique as any).mockResolvedValue({
      id: "binding-1",
      userId: "user-1",
      address: account.address.toLowerCase(),
      status: "active",
    });
    app = createApp();
  });

  it("requires an existing access session for bind", async () => {
    (prisma.session.findFirst as any).mockResolvedValue(null);
    const response = await createChallenge(app, "bind");
    expect(response.status).toBe(401);
  });

  it("accepts a marker-backed enrollment token only for bind", async () => {
    const enrollmentToken = mintWalletEnrollmentToken({ userId: "user-1" });
    const enrollment = verifyWalletEnrollmentToken(enrollmentToken);
    await getStore().set(walletEnrollmentStoreKey(enrollment.jti), "1", 60_000);

    const bind = await request(app)
      .post("/v1/wallet/challenges")
      .set("User-Agent", userAgent)
      .send({ address: account.address, purpose: "bind", recoveryToken: enrollmentToken });
    expect(bind.status).toBe(201);

    const rebind = await request(app)
      .post("/v1/wallet/challenges")
      .set("User-Agent", userAgent)
      .send({ address: account.address, purpose: "rebind", recoveryToken: enrollmentToken });
    expect(rebind.status).toBe(401);
  });

  it("resolves an active binding for login", async () => {
    const response = await request(app)
      .post("/v1/wallet/challenges")
      .set("User-Agent", userAgent)
      .send({ address: account.address, purpose: "login" });

    expect(response.status).toBe(201);
    expect(prisma.walletBinding.findUnique).toHaveBeenCalledWith({
      where: { address: account.address.toLowerCase() },
    });
    expect(response.body.message).toContain("Chain ID: 300");
    expect(response.body.message).toContain("mfa.example.com wants you to sign in");
    expect(response.body.message).toContain(account.address);
  });

  it("binds a password-started MFA challenge into the wallet proof", async () => {
    const mfaChallengeId = "550e8400-e29b-41d4-a716-446655440000";
    (prisma.mfaChallenge.findUnique as any).mockResolvedValue({
      id: mfaChallengeId,
      userId: "user-1",
      status: "pending",
      expiresAt: new Date(Date.now() + 60_000),
      ipHash: sha256Hex("::ffff:127.0.0.1"),
      userAgentHash: sha256Hex(userAgent),
    });
    const challenge = await request(app)
      .post("/v1/wallet/challenges")
      .set("User-Agent", userAgent)
      .send({ address: account.address, purpose: "login", mfaChallengeId });
    const signature = await account.signMessage({ message: challenge.body.message });
    const verified = await request(app)
      .post("/v1/wallet/challenges/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId: challenge.body.challengeId, address: account.address, signature });

    expect(verified.status).toBe(200);
    expect(verifyWalletProof(verified.body.walletProofToken, "login").mfaChallengeId)
      .toBe(mfaChallengeId);
  });

  it("requires a pending MFA challenge to belong to the login binding owner", async () => {
    (prisma.mfaChallenge.findUnique as any).mockResolvedValue({
      id: "550e8400-e29b-41d4-a716-446655440000",
      userId: "someone-else",
      status: "pending",
      expiresAt: new Date(Date.now() + 60_000),
      ipHash: sha256Hex("::ffff:127.0.0.1"),
      userAgentHash: sha256Hex(userAgent),
    });
    const response = await request(app)
      .post("/v1/wallet/challenges")
      .set("User-Agent", userAgent)
      .send({
        address: account.address,
        purpose: "login",
        mfaChallengeId: "550e8400-e29b-41d4-a716-446655440000",
      });
    expect(response.status).toBe(403);
  });

  it("requires a scoped recovery token for rebind", async () => {
    const missing = await request(app)
      .post("/v1/wallet/challenges")
      .set("User-Agent", userAgent)
      .send({ address: account.address, purpose: "rebind" });
    expect(missing.status).toBe(401);

    const wrongScope = signAccessToken({
      userId: "user-1",
      email: "user@example.com",
      roles: ["member"],
      sessionId: "session-1",
    });
    const rejected = await request(app)
      .post("/v1/wallet/challenges")
      .set("User-Agent", userAgent)
      .send({ address: account.address, purpose: "rebind", recoveryToken: wrongScope });
    expect(rejected.status).toBe(401);

    const recoveryToken = mintRecoveryToken({ userId: "user-1" });
    const recovery = verifyRecoveryToken(recoveryToken);
    await getStore().set(walletRecoveryStoreKey(recovery.jti, "rebind"), "1", 60_000);
    const accepted = await request(app)
      .post("/v1/wallet/challenges")
      .set("User-Agent", userAgent)
      .send({
        address: account.address,
        purpose: "rebind",
        recoveryToken,
      });
    expect(accepted.status).toBe(201);
  });

  it("verifies the correct signer and mints a purpose-bound wallet proof", async () => {
    const challenge = await createChallenge(app, "bind");
    const signature = await account.signMessage({ message: challenge.body.message });
    const response = await request(app)
      .post("/v1/wallet/challenges/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId: challenge.body.challengeId, address: account.address, signature });

    expect(response.status).toBe(200);
    const proof = verifyWalletProof(response.body.walletProofToken, "bind");
    expect(proof).toMatchObject({
      userId: "user-1",
      address: account.address.toLowerCase(),
      purpose: "bind",
      challengeId: challenge.body.challengeId,
      scope: "wallet:proof",
    });
    expect(() => verifyWalletProof(response.body.walletProofToken, "login")).toThrow();
  });

  it("rejects a wrong signer and consumes the challenge", async () => {
    const challenge = await createChallenge(app, "bind");
    const signature = await otherAccount.signMessage({ message: challenge.body.message });
    const first = await request(app)
      .post("/v1/wallet/challenges/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId: challenge.body.challengeId, address: account.address, signature });
    const replay = await request(app)
      .post("/v1/wallet/challenges/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId: challenge.body.challengeId, address: account.address, signature });
    expect(first.status).toBe(401);
    expect(replay.status).toBe(410);
  });

  it("rejects malformed Ethereum signatures without returning 500", async () => {
    const shortChallenge = await createChallenge(app, "bind");
    const short = await request(app)
      .post("/v1/wallet/challenges/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId: shortChallenge.body.challengeId, address: account.address, signature: "0x12" });
    expect(short.status).toBe(422);

    const invalidChallenge = await createChallenge(app, "bind");
    const invalid = await request(app)
      .post("/v1/wallet/challenges/verify")
      .set("User-Agent", userAgent)
      .send({
        challengeId: invalidChallenge.body.challengeId,
        address: account.address,
        signature: `0x${"00".repeat(65)}`,
      });
    expect(invalid.status).toBe(401);
  });

  it("rejects wrong address and request context", async () => {
    const wrongAddressChallenge = await createChallenge(app, "bind");
    const signature = await account.signMessage({ message: wrongAddressChallenge.body.message });
    const wrongAddress = await request(app)
      .post("/v1/wallet/challenges/verify")
      .set("User-Agent", userAgent)
      .send({
        challengeId: wrongAddressChallenge.body.challengeId,
        address: otherAccount.address,
        signature,
      });
    expect(wrongAddress.status).toBe(403);

    const contextChallenge = await createChallenge(app, "bind");
    const contextSignature = await account.signMessage({ message: contextChallenge.body.message });
    const wrongContext = await request(app)
      .post("/v1/wallet/challenges/verify")
      .set("User-Agent", "different-agent")
      .send({
        challengeId: contextChallenge.body.challengeId,
        address: account.address,
        signature: contextSignature,
      });
    expect(wrongContext.status).toBe(403);
  });

  it.each([
    ["domain", "mfa.example.com", "evil.example.com"],
    ["chain", "Chain ID: 300", "Chain ID: 1"],
  ])("rejects a stored message with a tampered %s", async (_kind, from, to) => {
    const challenge = await createChallenge(app, "bind");
    const key = `wallet:challenge:${challenge.body.challengeId}`;
    const stored = JSON.parse((await getStore().get(key))!);
    stored.message = stored.message.replace(from, to);
    await getStore().set(key, JSON.stringify(stored), 60_000);
    const signature = await account.signMessage({ message: challenge.body.message });
    const response = await request(app)
      .post("/v1/wallet/challenges/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId: challenge.body.challengeId, address: account.address, signature });
    expect(response.status).toBe(403);
  });

  it("rejects expired challenges and replay after success", async () => {
    const expiredChallenge = await createChallenge(app, "bind");
    const expiredKey = `wallet:challenge:${expiredChallenge.body.challengeId}`;
    const expired = JSON.parse((await getStore().get(expiredKey))!);
    expired.expiresAt = new Date(Date.now() - 1).toISOString();
    expired.message = expired.message.replace(/Expiration Time: .+/, `Expiration Time: ${expired.expiresAt}`);
    await getStore().set(expiredKey, JSON.stringify(expired), 60_000);
    const expiredSignature = await account.signMessage({ message: expired.message });
    const expiredResponse = await request(app)
      .post("/v1/wallet/challenges/verify")
      .set("User-Agent", userAgent)
      .send({ challengeId: expiredChallenge.body.challengeId, address: account.address, signature: expiredSignature });
    expect(expiredResponse.status).toBe(410);

    const challenge = await createChallenge(app, "bind");
    const signature = await account.signMessage({ message: challenge.body.message });
    const payload = { challengeId: challenge.body.challengeId, address: account.address, signature };
    expect((await request(app).post("/v1/wallet/challenges/verify").set("User-Agent", userAgent).send(payload)).status).toBe(200);
    expect((await request(app).post("/v1/wallet/challenges/verify").set("User-Agent", userAgent).send(payload)).status).toBe(410);
  });
});
