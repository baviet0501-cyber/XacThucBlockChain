import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("./db/prisma.js", () => ({
  prisma: {
    user: { findUnique: vi.fn() },
    factor: { findUnique: vi.fn(), findFirst: vi.fn(), create: vi.fn(), update: vi.fn(), findMany: vi.fn() },
    recoveryCode: { createMany: vi.fn() },
    session: { create: vi.fn(), updateMany: vi.fn() },
    mfaChallenge: { create: vi.fn(), findUnique: vi.fn(), update: vi.fn() },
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

vi.mock("./zkp/zkauth.js", async (importOriginal) => ({
  ...(await importOriginal()),
  verifyZkAuthProof: vi.fn(() => true),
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
      return true;
    },
    hasChainConfig: false,
    get isStrictBlockchainMode() {
      return false;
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

const merkleProof = {
  leafHash: "leaf",
  branchHashes: ["branch"],
  pathIndices: [0],
  root: "root",
};

describe("ZK route ownership checks", () => {
  let app: any;

  beforeEach(() => {
    vi.clearAllMocks();
    app = createApp();
  });

  it("should reject ZKPass verify when factor belongs to another user", async () => {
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

  it("should return factor label as canonical uid for zkpass challenge", async () => {
    const { prisma } = await import("./db/prisma.js");
    (prisma.mfaChallenge.findUnique as any).mockResolvedValue({ userId: "user-1" });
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

  it("should reject zkAuth verify when factor belongs to another user", async () => {
    const { prisma } = await import("./db/prisma.js");
    await getStore().set(
      "zkauth:challenge:550e8400-e29b-41d4-a716-446655440003",
      JSON.stringify({ timestep: 1, merkleRoot: "root" })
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
        token: "123456",
        merkleProof,
      });

    expect(res.status).toBe(403);
  });

  it("should reject stub proof endpoint outside development", async () => {
    vi.spyOn(config, "allowDevStubs", "get").mockReturnValue(false);
    const { prisma } = await import("./db/prisma.js");
    (prisma.factor.findFirst as any).mockResolvedValue({
      id: "factor-1",
      userId: "user-1",
      type: "zk_passwordless",
      status: "active",
      commitment: "0x" + "1".repeat(64),
    });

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

  it("should reject zkAuth verify when root is revoked on-chain", async () => {
    const { prisma } = await import("./db/prisma.js");
    vi.spyOn(chainClient.merkleRootRegistry, "verifyActiveRoot").mockResolvedValue(false);
    await getStore().set(
      "zkauth:challenge:550e8400-e29b-41d4-a716-446655440005",
      JSON.stringify({ timestep: 1, merkleRoot: "root" })
    );
    (prisma.mfaChallenge.findUnique as any).mockResolvedValue({ userId: "user-1" });
    (prisma.factor.findUnique as any).mockResolvedValue({
      id: "550e8400-e29b-41d4-a716-446655440006",
      userId: "user-1",
      type: "zk_totp",
      merkleRoot: "root",
    });

    const res = await request(app)
      .post("/v1/zkauth/verify")
      .send({
        challengeId: "550e8400-e29b-41d4-a716-446655440005",
        factorId: "550e8400-e29b-41d4-a716-446655440006",
        token: "123456",
        merkleProof,
      });

    expect(res.status).toBe(403);
    expect(res.body.error).toContain("revoked on-chain");
  });
});
