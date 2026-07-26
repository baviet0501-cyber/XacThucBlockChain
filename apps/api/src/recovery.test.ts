import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./db/prisma.js", () => {
  const prisma = {
    $transaction: vi.fn(async (callback: (tx: typeof prisma) => unknown) => callback(prisma)),
    user: { findUnique: vi.fn() },
    factor: { findMany: vi.fn(), update: vi.fn(), count: vi.fn() },
    factorCredentialEnvelope: { deleteMany: vi.fn() },
    walletBinding: { findUnique: vi.fn(), update: vi.fn() },
    mfaChallenge: { findUnique: vi.fn(), updateMany: vi.fn() },
    recoveryCode: { findMany: vi.fn(), updateMany: vi.fn(), createMany: vi.fn(), deleteMany: vi.fn() },
    session: { create: vi.fn(), updateMany: vi.fn(), findFirst: vi.fn() },
    authEvent: { create: vi.fn(), updateMany: vi.fn(async () => ({ count: 1 })), update: vi.fn() },
    auditAnchor: { upsert: vi.fn() },
  };
  return { prisma };
});

vi.mock("./config.js", () => ({
  config: {
    jwtSecret: "recovery-test-secret",
    refreshJwtSecret: "recovery-test-refresh",
    jwtExpiresIn: "15m",
    refreshExpiresIn: "30d",
    appEncryptionKey: "test-key-32-bytes-long-for-testing!",
    webOrigin: "http://localhost:5173",
    issuerName: "Test MFA",
    chainId: 300,
    isDev: true,
    hasChainConfig: false,
    redisUrl: undefined,
    get isStrictBlockchainMode() { return false; },
    get allowDevStubs() { return true; },
    get isRealZkPassProofMode() { return false; },
  },
}));

vi.mock("./modules/chain/client.js", () => ({
  chainClient: {
    enabled: false,
    commitmentRegistry: { verify: vi.fn(), revoke: vi.fn() },
    merkleRootRegistry: { verifyActiveRoot: vi.fn(), revokeRoot: vi.fn() },
    auditTrail: { anchorEvent: vi.fn(async () => null) },
    registryAddresses: { commitment: null, merkleRoot: null },
    waitForTx: vi.fn(),
  },
}));

import request from "supertest";
import { createApp } from "./app.js";
import { prisma } from "./db/prisma.js";
import { createRecoveryCodeHash, sha256Hex } from "./security.js";

const app = createApp();
const userAgent = "recovery-test-agent";
const challengeId = "550e8400-e29b-41d4-a716-446655440000";
const userId = "user-1";
const walletAddress = "0x1111111111111111111111111111111111111111";
const VALID_CODE = "A1B2C3D4";

let challenge: any;

function post(body: Record<string, unknown>) {
  return request(app)
    .post("/v1/auth/recovery/reset-factors")
    .set("User-Agent", userAgent)
    .send(body);
}

/** The three populations that cannot complete MFA and cannot reach re-enrollment. */
const strandedFactors = {
  "expired payload-v1 zkAuth": [{
    id: "factor-v1", userId, type: "zk_totp", status: "active",
    commitment: null, merkleRoot: "71", zkAuthPreviousRoot: null,
  }],
  "lost wallet with a ZKPass factor": [{
    id: "factor-zkpass", userId, type: "zk_passwordless", status: "active",
    commitment: "123", merkleRoot: null, zkAuthPreviousRoot: null,
  }],
  "payload-v2 zkAuth whose wallet cannot decrypt": [{
    id: "factor-v2", userId, type: "zk_totp", status: "active",
    commitment: null, merkleRoot: "72", zkAuthPreviousRoot: "71",
  }],
};

describe("account recovery", () => {
  beforeEach(async () => {
    vi.clearAllMocks();

    challenge = {
      id: challengeId,
      userId,
      status: "pending",
      attempts: 0,
      ipHash: sha256Hex("::ffff:127.0.0.1"),
      userAgentHash: sha256Hex(userAgent),
      expiresAt: new Date(Date.now() + 60_000),
    };

    (prisma.mfaChallenge.findUnique as any).mockImplementation(async () => challenge);
    (prisma.mfaChallenge.updateMany as any).mockImplementation(async ({ data }: any) => {
      if (data.status) {
        challenge.status = data.status;
        return { count: 1 };
      }
      if (data.attempts?.increment) {
        if (challenge.attempts >= 5 || challenge.status !== "pending") return { count: 0 };
        challenge.attempts += data.attempts.increment;
        return { count: 1 };
      }
      return { count: 0 };
    });

    (prisma.recoveryCode.findMany as any).mockResolvedValue([
      { id: "code-1", codeHash: await createRecoveryCodeHash(VALID_CODE), usedAt: null },
    ]);
    (prisma.recoveryCode.updateMany as any).mockResolvedValue({ count: 1 });
    (prisma.factor.findMany as any).mockResolvedValue(strandedFactors["expired payload-v1 zkAuth"]);
    (prisma.factor.update as any).mockResolvedValue({});
    (prisma.factorCredentialEnvelope.deleteMany as any).mockResolvedValue({ count: 1 });
    (prisma.walletBinding.findUnique as any).mockResolvedValue({
      id: "binding-1", userId, address: walletAddress, chainId: 300, status: "active",
    });
    (prisma.walletBinding.update as any).mockResolvedValue({});
    (prisma.session.updateMany as any).mockResolvedValue({ count: 2 });
    (prisma.authEvent.create as any).mockResolvedValue({ id: "event-1" });
  });

  it.each(Object.entries(strandedFactors))(
    "lets a user stranded by %s tear their factors down",
    async (_label, factors) => {
      (prisma.factor.findMany as any).mockResolvedValue(factors);

      const response = await post({ challengeId, recoveryCode: VALID_CODE });

      expect(response.status).toBe(200);
      expect(response.body).toEqual({
        status: "factors_reset",
        factorsRevoked: factors.length,
        walletUnbound: true,
      });
      for (const factor of factors) {
        expect(prisma.factor.update).toHaveBeenCalledWith(expect.objectContaining({
          where: { id: factor.id },
          data: expect.objectContaining({ status: "revoked" }),
        }));
        expect(prisma.factorCredentialEnvelope.deleteMany).toHaveBeenCalledWith({
          where: { factorId: factor.id },
        });
      }
    }
  );

  // The whole point of returning no token: a redeemed recovery code must never
  // be able to stand in for the second factor it just removed.
  it("issues no session and no token", async () => {
    const response = await post({ challengeId, recoveryCode: VALID_CODE });

    expect(response.status).toBe(200);
    expect(response.body).not.toHaveProperty("accessToken");
    expect(prisma.session.create).not.toHaveBeenCalled();
    expect(response.headers["set-cookie"]).toBeUndefined();
  });

  it("revokes the wallet binding and every live session", async () => {
    await post({ challengeId, recoveryCode: VALID_CODE });

    expect(prisma.walletBinding.update).toHaveBeenCalledWith(expect.objectContaining({
      where: { id: "binding-1" },
      data: expect.objectContaining({ status: "revoked" }),
    }));
    expect(prisma.session.updateMany).toHaveBeenCalledWith(expect.objectContaining({
      where: { userId, revokedAt: null },
      data: expect.objectContaining({ revokedAt: expect.any(Date) }),
    }));
  });

  it("marks the redeemed code used before revoking anything", async () => {
    await post({ challengeId, recoveryCode: VALID_CODE });

    expect(prisma.recoveryCode.updateMany).toHaveBeenCalledWith(expect.objectContaining({
      where: { id: "code-1", usedAt: null },
      data: expect.objectContaining({ usedAt: expect.any(Date) }),
    }));
  });

  it("rejects a wrong code without touching any factor", async () => {
    const response = await post({ challengeId, recoveryCode: "DEADBEEF" });

    expect(response.status).toBe(401);
    expect(response.body.error?.code ?? response.body.code).toBe("RECOVERY_001");
    expect(prisma.factor.update).not.toHaveBeenCalled();
    expect(prisma.walletBinding.update).not.toHaveBeenCalled();
  });

  it("reports a distinct code when the account has no recovery codes at all", async () => {
    (prisma.recoveryCode.findMany as any).mockResolvedValue([]);

    const response = await post({ challengeId, recoveryCode: VALID_CODE });

    expect(response.status).toBe(401);
    expect(response.body.error?.code ?? response.body.code).toBe("RECOVERY_002");
  });

  it("spends an MFA attempt per try and cuts off brute force", async () => {
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const denied = await post({ challengeId, recoveryCode: "DEADBEEF" });
      expect(denied.status).toBe(401);
    }
    expect(challenge.attempts).toBe(5);

    const exhausted = await post({ challengeId, recoveryCode: VALID_CODE });
    expect(exhausted.status).toBe(429);
    expect(prisma.factor.update).not.toHaveBeenCalled();
  });

  it("refuses a challenge raised from a different client context", async () => {
    const response = await request(app)
      .post("/v1/auth/recovery/reset-factors")
      .set("User-Agent", "someone-else")
      .send({ challengeId, recoveryCode: VALID_CODE });

    expect(response.status).toBe(403);
    expect(prisma.factor.update).not.toHaveBeenCalled();
  });

  it("refuses a challenge that was already consumed", async () => {
    challenge.status = "verified";

    const response = await post({ challengeId, recoveryCode: VALID_CODE });

    expect(response.status).toBe(400);
    expect(prisma.factor.update).not.toHaveBeenCalled();
  });

  it("consumes the challenge so the same code cannot be replayed", async () => {
    const first = await post({ challengeId, recoveryCode: VALID_CODE });
    expect(first.status).toBe(200);

    const replay = await post({ challengeId, recoveryCode: VALID_CODE });
    expect(replay.status).toBe(400);
  });
});
