import { describe, expect, it, vi } from "vitest";

vi.mock("./db/prisma.js", () => ({
  prisma: {
    user: { findUnique: vi.fn(), create: vi.fn(), update: vi.fn() },
    credential: { findFirst: vi.fn() },
    factor: { findUnique: vi.fn(), findFirst: vi.fn(), findMany: vi.fn(), create: vi.fn(), update: vi.fn(), updateMany: vi.fn(), upsert: vi.fn() },
    session: { create: vi.fn(), findFirst: vi.fn(), updateMany: vi.fn() },
    mfaChallenge: { create: vi.fn(), findUnique: vi.fn(), updateMany: vi.fn() },
    authEvent: { create: vi.fn(), update: vi.fn(), findMany: vi.fn(), findUnique: vi.fn(), count: vi.fn(), groupBy: vi.fn() },
    auditAnchor: { upsert: vi.fn() },
    contractState: { findMany: vi.fn() },
    merkleTreeCache: { upsert: vi.fn() },
    walletBinding: { findUnique: vi.fn(), findMany: vi.fn(), create: vi.fn(), update: vi.fn(), updateMany: vi.fn(), upsert: vi.fn() },
    walletCredentialBundle: { upsert: vi.fn(), delete: vi.fn(), deleteMany: vi.fn() },
    recoveryCode: { createMany: vi.fn(), findMany: vi.fn(), updateMany: vi.fn(), deleteMany: vi.fn() },
    $transaction: vi.fn(async (callback: any) => callback()),
  },
}));

vi.mock("./config.js", () => ({
  config: {
    webOrigin: "http://localhost:5173",
    jwtSecret: "test-secret",
    refreshJwtSecret: "test-refresh-secret",
    jwtExpiresIn: "15m",
    refreshExpiresIn: "30d",
    appEncryptionKey: "test-key-32-bytes-long-for-testing!",
    chainId: 300,
    isDev: true,
    hasChainConfig: false,
    get isStrictBlockchainMode() { return false; },
    get isRealZkPassProofMode() { return false; },
  },
}));

vi.mock("./modules/chain/client.js", () => ({
  chainClient: {
    get enabled() { return false; },
    commitmentRegistry: { verify: vi.fn(), revoke: vi.fn() },
    merkleRootRegistry: { verifyActiveRoot: vi.fn(), revokeRoot: vi.fn() },
    auditTrail: { anchorEvent: vi.fn() },
  },
}));

import request from "supertest";
import { createApp } from "./app.js";

describe("removed wallet login and recovery routes", () => {
  const app = createApp();

  it.each([
    "/v1/auth/wallet/start",
    "/v1/auth/wallet/verify-zkpass",
    "/v1/auth/wallet/verify-zkauth",
    "/v1/auth/recovery/start",
    "/v1/auth/recovery/rebind",
  ])("returns Express 404 for %s", async (path) => {
    const response = await request(app).post(path).send({});
    expect(response.status).toBe(404);
  });
});
