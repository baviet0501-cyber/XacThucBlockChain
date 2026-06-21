import { describe, it, expect, vi, beforeEach } from "vitest";

// Mock Prisma
vi.mock("./db/prisma.js", () => ({
  prisma: {
    user: {
      findUnique: vi.fn(),
      findFirst: vi.fn(),
      create: vi.fn(),
      update: vi.fn(),
    },
    credential: { findFirst: vi.fn() },
    factor: { findUnique: vi.fn(), findFirst: vi.fn(), create: vi.fn(), update: vi.fn(), findMany: vi.fn() },
    recoveryCode: { createMany: vi.fn() },
    session: { create: vi.fn(), findFirst: vi.fn(), updateMany: vi.fn() },
    mfaChallenge: { create: vi.fn(), findUnique: vi.fn(), update: vi.fn() },
    authEvent: { create: vi.fn(), findMany: vi.fn(), findUnique: vi.fn(), count: vi.fn(), groupBy: vi.fn() },
    auditAnchor: { create: vi.fn() },
    contractState: { findMany: vi.fn() },
    merkleTreeCache: { upsert: vi.fn() },
  },
}));

// Mock config
vi.mock("./config.js", () => ({
  config: {
    appEncryptionKey: "test-key-32-bytes-long-for-testing!",
    jwtSecret: "test-jwt-secret",
    jwtExpiresIn: "15m",
    refreshExpiresIn: "30d",
    issuerName: "Test MFA",
    webOrigin: "http://localhost:5173",
    isDev: true,
  },
}));

import request from "supertest";
import { createApp } from "./app.js";

describe("Auth API", () => {
  let app: any;

  beforeEach(() => {
    vi.clearAllMocks();
    app = createApp();
  });

  describe("POST /v1/auth/register", () => {
    it("should return 422 for invalid email", async () => {
      const res = await request(app)
        .post("/v1/auth/register")
        .send({ email: "invalid", password: "TestPass123!", displayName: "Test" });
      expect(res.status).toBe(422);
    });

    it("should return 422 for weak password", async () => {
      const res = await request(app)
        .post("/v1/auth/register")
        .send({ email: "test@test.com", password: "weak", displayName: "Test" });
      expect(res.status).toBe(422);
    });

    it("should return 422 for missing displayName", async () => {
      const res = await request(app)
        .post("/v1/auth/register")
        .send({ email: "test@test.com", password: "TestPass123!" });
      expect(res.status).toBe(422);
    });
  });

  describe("POST /v1/auth/login", () => {
    it("should return 422 for missing password", async () => {
      const res = await request(app)
        .post("/v1/auth/login")
        .send({ email: "test@test.com" });
      expect(res.status).toBe(422);
    });

    it("should return 401 for non-existent user", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.user.findUnique as any).mockResolvedValue(null);

      const res = await request(app)
        .post("/v1/auth/login")
        .send({ email: "nonexistent@test.com", password: "TestPass123!" });
      expect(res.status).toBe(401);
    });
  });

  describe("POST /v1/auth/refresh", () => {
    it("should return 422 for missing refreshToken", async () => {
      const res = await request(app)
        .post("/v1/auth/refresh")
        .send({});
      expect(res.status).toBe(422);
    });
  });

  describe("GET /v1/auth/me", () => {
    it("should return 401 without auth token", async () => {
      const res = await request(app).get("/v1/auth/me");
      expect(res.status).toBe(401);
    });
  });
});
