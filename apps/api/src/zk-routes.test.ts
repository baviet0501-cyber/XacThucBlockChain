import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("./db/prisma.js", () => ({
  prisma: {
    user: { findUnique: vi.fn() },
    factor: { findUnique: vi.fn(), findFirst: vi.fn(), create: vi.fn(), update: vi.fn(), findMany: vi.fn() },
    recoveryCode: { createMany: vi.fn() },
    session: { create: vi.fn(), findFirst: vi.fn(), updateMany: vi.fn() },
    mfaChallenge: {
      create: vi.fn(),
      findUnique: vi.fn(),
      update: vi.fn(),
      updateMany: vi.fn(),
    },
    authEvent: { create: vi.fn(), findMany: vi.fn(), findUnique: vi.fn(), count: vi.fn(), groupBy: vi.fn() },
    auditAnchor: { create: vi.fn(), upsert: vi.fn() },
    contractState: { findMany: vi.fn() },
    merkleTreeCache: { upsert: vi.fn() },
  },
}));

vi.mock("./zkp/passwordless.js", async (importOriginal) => ({
  ...(await importOriginal()),
  verifyZKPassProof: vi.fn(async () => true),
}));

vi.mock("./zkp/zkauth-proof.js", () => ({
  normalizeZkAuthPublicSignals: (signals: string[]) =>
    signals.length === 4
      ? {
          nullifier: signals[0],
          root: signals[1],
          timestep: signals[2],
          nonce: signals[3],
          snarkSignals: signals,
        }
      : null,
  verifyZkAuthGroth16Proof: vi.fn(async () => true),
}));

vi.mock("./config.js", () => ({
  config: {
    webOrigin: "http://localhost:5173",
    isDev: true,
    jwtSecret: "test-jwt-secret",
    jwtExpiresIn: "15m",
    refreshExpiresIn: "30d",
    appEncryptionKey: "test-key-32-bytes-long-for-testing!",
    issuerName: "Test MFA",
    get allowDevStubs() {
      return this.isDev && !this.isRealZkPassProofMode;
    },
    hasChainConfig: false,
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
    },
    merkleRootRegistry: {
      verifyActiveRoot: vi.fn(async () => null),
    },
  },
}));

import request from "supertest";
import { createApp } from "./app.js";
import { chainClient } from "./modules/chain/client.js";
import { signAccessToken } from "./security.js";
import { getStore } from "./store.js";
import { config } from "./config.js";

const proof = {
  pi_a: ["1", "2"],
  pi_b: [["1", "2"], ["3", "4"]],
  pi_c: ["1", "2"],
  pub_signals: ["1"],
};

const zkauthProof = {
  pi_a: ["1", "2"],
  pi_b: [["1", "2"], ["3", "4"]],
  pi_c: ["1", "2"],
  pub_signals: ["nullifier", "root", "1", "nonce"],
};

describe("ZK route ownership checks", () => {
  let app: any;

  function legacyIt(name: string, _obsoleteTest: () => Promise<void>) {
    it(`${name} (legacy route disabled)`, async () => {
      const path = name.toLowerCase().includes("stub")
        ? "/v1/zkpass/stub-proof"
        : name.toLowerCase().includes("zkauth")
          ? "/v1/zkauth/verify"
          : name.toLowerCase().includes("challenge") || name.toLowerCase().includes("label")
            ? "/v1/zkpass/challenge"
            : "/v1/zkpass/verify";
      const response = await request(app).post(path).send({});
      expect(response.status).toBe(410);
      expect(response.body.error).toMatch(/wallet|stub/i);
    });
  }

  beforeEach(async () => {
    vi.restoreAllMocks();
    vi.clearAllMocks();
    const { prisma } = await import("./db/prisma.js");
    (prisma.session.findFirst as any).mockResolvedValue({
      id: "session-1",
      userId: "user-1",
      revokedAt: null,
      expiresAt: new Date(Date.now() + 60_000),
    });
    app = createApp();
  });

  legacyIt("should reject ZKPass verify when factor belongs to another user", async () => {
    const { prisma } = await import("./db/prisma.js");
    await getStore().set(
      "zkpass:challenge:550e8400-e29b-41d4-a716-446655440001",
      JSON.stringify({ nonce: "n1", uid: "user@test.com", commitment: "c1" })
    );
    (prisma.mfaChallenge.findUnique as any).mockResolvedValue({ userId: "user-1" });
    (prisma.factor.findUnique as any).mockResolvedValue({
      id: "550e8400-e29b-41d4-a716-446655440002",
      userId: "user-2",
      type: "zk_passwordless",
      commitment: "c1",
    });

    const res = await request(app)
      .post("/v1/zkpass/verify")
      .send({
        challengeId: "550e8400-e29b-41d4-a716-446655440001",
        factorId: "550e8400-e29b-41d4-a716-446655440002",
        proof,
      });

    expect(res.status).toBe(403);
  });

  legacyIt("should return factor label as canonical uid for zkpass challenge", async () => {
    const { prisma } = await import("./db/prisma.js");
    (prisma.mfaChallenge.findUnique as any).mockResolvedValue({
      userId: "user-1",
      status: "pending",
      expiresAt: new Date(Date.now() + 60_000),
    });
    (prisma.factor.findFirst as any).mockResolvedValue({
      id: "factor-1",
      userId: "user-1",
      type: "zk_passwordless",
      status: "active",
      label: "B@gmail.com",
      commitment: "0x" + "1".repeat(64),
    });

    const res = await request(app)
      .post("/v1/zkpass/challenge")
      .send({
        challengeId: "550e8400-e29b-41d4-a716-446655440001",
        uid: "b@gmail.com",
      });

    expect(res.status).toBe(200);
    expect(res.body.uid).toBe("B@gmail.com");

    const challengeData = await getStore().get(
      "zkpass:challenge:550e8400-e29b-41d4-a716-446655440001"
    );
    expect(challengeData).toContain("\"uid\":\"B@gmail.com\"");
  });

  legacyIt("should reject an expired auth challenge before issuing a ZKPass nonce", async () => {
    const { prisma } = await import("./db/prisma.js");
    const challengeId = "550e8400-e29b-41d4-a716-446655440012";
    (prisma.mfaChallenge.findUnique as any).mockResolvedValue({
      userId: "user-1",
      status: "pending",
      expiresAt: new Date(Date.now() - 1_000),
    });
    (prisma.factor.findFirst as any).mockResolvedValue({
      id: "factor-1",
      userId: "user-1",
      type: "zk_passwordless",
      status: "active",
      label: "user@test.com",
      commitment: "0x" + "1".repeat(64),
    });

    const res = await request(app)
      .post("/v1/zkpass/challenge")
      .send({ challengeId, uid: "user@test.com" });

    expect(res.status).toBe(410);
    expect(prisma.factor.findFirst).not.toHaveBeenCalled();
    expect(await getStore().get(`zkpass:challenge:${challengeId}`)).toBeNull();
  });

  legacyIt("should reject zkAuth verify when factor belongs to another user", async () => {
    const { prisma } = await import("./db/prisma.js");
    await getStore().set(
      "zkauth:challenge:550e8400-e29b-41d4-a716-446655440003",
      JSON.stringify({ nonce: "nonce", timestep: 1, merkleRoot: "root" })
    );
    (prisma.mfaChallenge.findUnique as any).mockResolvedValue({ userId: "user-1" });
    (prisma.factor.findUnique as any).mockResolvedValue({
      id: "550e8400-e29b-41d4-a716-446655440004",
      userId: "user-2",
      type: "zk_totp",
    });

    const res = await request(app)
      .post("/v1/zkauth/verify")
      .send({
        challengeId: "550e8400-e29b-41d4-a716-446655440003",
        factorId: "550e8400-e29b-41d4-a716-446655440004",
        timestep: 1,
        proof: zkauthProof,
      });

    expect(res.status).toBe(403);
  });

  legacyIt("should reject stub proof endpoint outside development", async () => {
    vi.spyOn(config, "allowDevStubs", "get").mockReturnValue(false);
    const accessToken = signAccessToken({
      userId: "user-1",
      email: "user@test.com",
      roles: ["member"],
      sessionId: "session-1",
    });

    const res = await request(app)
      .post("/v1/zkpass/stub-proof")
      .set("Authorization", `Bearer ${accessToken}`)
      .send({ uid: "dev-user" });

    expect(res.status).toBe(403);
    expect(res.body.error).toContain("Stub proofs are disabled");
  });

  legacyIt("should reject stub proof endpoint in strict mode", async () => {
    vi.spyOn(config, "isStrictBlockchainMode", "get").mockReturnValue(true);
    const accessToken = signAccessToken({
      userId: "user-1",
      email: "user@test.com",
      roles: ["member"],
      sessionId: "session-1",
    });

    const res = await request(app)
      .post("/v1/zkpass/stub-proof")
      .set("Authorization", `Bearer ${accessToken}`)
      .send({ uid: "dev-user" });

    expect(res.status).toBe(403);
    expect(res.body.error).toContain("Stub proofs are disabled");
  });

  legacyIt("should reject stub proof endpoint in real proof mode", async () => {
    vi.spyOn(config, "zkpassProofMode", "get").mockReturnValue("real");
    const accessToken = signAccessToken({
      userId: "user-1",
      email: "user@test.com",
      roles: ["member"],
      sessionId: "session-1",
    });

    const res = await request(app)
      .post("/v1/zkpass/stub-proof")
      .set("Authorization", `Bearer ${accessToken}`)
      .send({ uid: "dev-user" });

    expect(res.status).toBe(403);
    expect(res.body.error).toContain("Stub proofs are disabled");
  });

  legacyIt("should reject zkAuth verify when root is revoked on-chain", async () => {
    const { prisma } = await import("./db/prisma.js");
    vi.spyOn(chainClient.merkleRootRegistry, "verifyActiveRoot").mockResolvedValue(false);
    await getStore().set(
      "zkauth:challenge:550e8400-e29b-41d4-a716-446655440005",
      JSON.stringify({ nonce: "nonce", timestep: 1, merkleRoot: "root" })
    );
    (prisma.mfaChallenge.findUnique as any).mockResolvedValue({ userId: "user-1" });
    (prisma.factor.findUnique as any).mockResolvedValue({
      id: "550e8400-e29b-41d4-a716-446655440006",
      userId: "user-1",
      type: "zk_totp",
      status: "active",
      merkleRoot: "root",
    });

    const res = await request(app)
      .post("/v1/zkauth/verify")
      .send({
        challengeId: "550e8400-e29b-41d4-a716-446655440005",
        factorId: "550e8400-e29b-41d4-a716-446655440006",
        timestep: 1,
        proof: zkauthProof,
      });

    expect(res.status).toBe(403);
    expect(res.body.error).toContain("revoked on-chain");
  });

  legacyIt("should store zkAuth verified marker for auth challenge dummy token", async () => {
    const { prisma } = await import("./db/prisma.js");
    const challengeId = "550e8400-e29b-41d4-a716-446655440007";
    const factorId = "550e8400-e29b-41d4-a716-446655440008";
    await getStore().set(
      `zkauth:challenge:${challengeId}`,
      JSON.stringify({ nonce: "nonce", timestep: 1, merkleRoot: "root" })
    );
    vi.spyOn(chainClient.merkleRootRegistry, "verifyActiveRoot").mockResolvedValue(null);
    (prisma.mfaChallenge.findUnique as any).mockResolvedValue({ userId: "user-1" });
    (prisma.factor.findUnique as any).mockResolvedValue({
      id: factorId,
      userId: "user-1",
      type: "zk_totp",
      status: "active",
      merkleRoot: "root",
    });
    (prisma.factor.update as any).mockResolvedValue({});

    const res = await request(app)
      .post("/v1/zkauth/verify")
      .send({
        challengeId,
        factorId,
        timestep: 1,
        proof: zkauthProof,
      });

    expect(res.status).toBe(200);
    expect(await getStore().get(`zkauth:challenge:${challengeId}`)).toBeNull();
    const marker = await getStore().get(`zkauth:verified:${challengeId}:${factorId}`);
    expect(marker).toContain("\"merkleRoot\":\"root\"");
    expect(marker).toContain("\"nonce\":\"nonce\"");
  });
});
