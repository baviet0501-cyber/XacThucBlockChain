import { describe, it, expect, vi, beforeEach } from "vitest";

// Mock Prisma
vi.mock("./db/prisma.js", () => ({
  prisma: {
    user: { findUnique: vi.fn() },
    factor: { findUnique: vi.fn(), findFirst: vi.fn(), create: vi.fn(), update: vi.fn(), findMany: vi.fn() },
    recoveryCode: { createMany: vi.fn() },
    merkleTreeCache: { upsert: vi.fn() },
  },
}));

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

vi.mock("./security.js", async (importOriginal) => ({
  ...(await importOriginal()),
  signAccessToken: vi.fn(() => "mock-access-token"),
  signRefreshToken: vi.fn(() => "mock-refresh-token"),
  verifyToken: vi.fn(() => ({ userId: "user-1" })),
}));

import request from "supertest";
import { createApp } from "./app.js";

describe("Factor API", () => {
  let app: any;

  beforeEach(() => {
    vi.clearAllMocks();
    app = createApp();
  });

  describe("GET /v1/factors", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app).get("/v1/factors");
      expect(res.status).toBe(401);
    });
  });

  describe("POST /v1/factors/totp/enroll", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app)
        .post("/v1/factors/totp/enroll")
        .send({});
      expect(res.status).toBe(401);
    });
  });

  describe("POST /v1/factors/totp/confirm", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app)
        .post("/v1/factors/totp/confirm")
        .send({ factorId: "00000000-0000-0000-0000-000000000000", token: "123456" });
      expect(res.status).toBe(401);
    });

    it("should return 422 for invalid token length", async () => {
      const res = await request(app)
        .post("/v1/factors/totp/confirm")
        .set("Authorization", "Bearer mock-token")
        .send({ factorId: "00000000-0000-0000-0000-000000000000", token: "12345" });
      expect(res.status).toBe(422);
    });
  });

  describe("POST /v1/factors/zkpass/enroll", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app)
        .post("/v1/factors/zkpass/enroll")
        .send({ uid: "testuser", commitment: "0xabc", publicKey: "0xdef", circuitVersion: "v1" });
      expect(res.status).toBe(401);
    });
  });

  describe("POST /v1/factors/zkauth/enroll", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app)
        .post("/v1/factors/zkauth/enroll")
        .send({
          merkleRoot: "0xroot",
          treeStorageUri: "ipfs://test",
          circuitVersion: "v1.0.0",
          chainId: 10,
        });
      expect(res.status).toBe(401);
    });
  });

  describe("DELETE /v1/factors/:id", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app)
        .delete("/v1/factors/00000000-0000-0000-0000-000000000000");
      expect(res.status).toBe(401);
    });
  });

  describe("GET /v1/factors hides revoked", () => {
    it("should exclude revoked factors from the list", async () => {
      const { prisma } = await import("./db/prisma.js");
      // Capture the where-clause passed to findMany to assert revoked is excluded
      let capturedWhere: any;
      (prisma.factor.findMany as any).mockImplementation((args: any) => {
        capturedWhere = args.where;
        return Promise.resolve([]);
      });

      const res = await request(app)
        .get("/v1/factors")
        .set("Authorization", "Bearer mock-token");

      expect(res.status).toBe(200);
      expect(capturedWhere.status).toBeDefined();
      // status filter must NOT match "revoked" — i.e. it's an in-list of active/pending
      expect(JSON.stringify(capturedWhere.status)).not.toContain("revoked");
    });
  });

  describe("POST /v1/factors/totp/enroll blocks when active", () => {
    it("should return 409 FACTOR_008 when an active totp factor exists", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.user.findUnique as any).mockResolvedValue({ id: "user-1", email: "a@b.co" });
      const existing = { id: "old-factor", userId: "user-1", type: "totp", status: "active" };
      (prisma.factor.findFirst as any).mockResolvedValue(existing);

      const res = await request(app)
        .post("/v1/factors/totp/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({});

      expect(res.status).toBe(409);
      expect(res.body.code).toBe("FACTOR_008");
      // Must NOT create a new factor
      expect(prisma.factor.create).not.toHaveBeenCalled();
    });

    it("should upsert (reset) a revoked totp factor and return no verificationCode", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.user.findUnique as any).mockResolvedValue({ id: "user-1", email: "a@b.co" });
      const revoked = { id: "old-factor", userId: "user-1", type: "totp", status: "revoked" };
      (prisma.factor.findFirst as any).mockResolvedValue(revoked);
      (prisma.factor.update as any).mockResolvedValue({
        id: "old-factor", userId: "user-1", type: "totp", status: "pending",
      });

      const res = await request(app)
        .post("/v1/factors/totp/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({});

      expect(res.status).toBe(201);
      expect(res.body.factorId).toBe("old-factor");
      // verificationCode must be absent
      expect(res.body.verificationCode).toBeUndefined();
      // create() must NOT run — we update the existing row
      expect(prisma.factor.create).not.toHaveBeenCalled();
      // update() resets the row to pending with a fresh secret
      expect(prisma.factor.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: "old-factor" },
          data: expect.objectContaining({ status: "pending" }),
        })
      );
    });
  });

  describe("POST /v1/factors/zkpass/enroll blocks when active", () => {
    it("should return 409 FACTOR_008 when an active zkpass factor exists", async () => {
      const { prisma } = await import("./db/prisma.js");
      const existing = {
        id: "old-zkpass",
        userId: "user-1",
        type: "zk_passwordless",
        status: "active",
      };
      // findFirst is called twice: UID uniqueness check (null), then user lookup (existing).
      (prisma.factor.findFirst as any)
        .mockResolvedValueOnce(null)            // UID uniqueness
        .mockResolvedValueOnce(existing);       // user's existing zkpass factor
      (prisma.factor.update as any).mockResolvedValue({});

      const res = await request(app)
        .post("/v1/factors/zkpass/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          uid: "testuser",
          commitment: "0xnewcommitment",
          circuitVersion: "v1",
        });

      expect(res.status).toBe(409);
      expect(res.body.code).toBe("FACTOR_008");
      expect(prisma.factor.create).not.toHaveBeenCalled();
    });

    it("should enroll (create) when no existing factor and return no recoveryPhrase", async () => {
      const { prisma } = await import("./db/prisma.js");
      // No UID conflict, no existing user factor.
      (prisma.factor.findFirst as any).mockResolvedValue(null);
      (prisma.factor.create as any).mockResolvedValue({
        id: "new-zkpass",
        userId: "user-1",
        type: "zk_passwordless",
        status: "active",
      });

      const res = await request(app)
        .post("/v1/factors/zkpass/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          uid: "testuser",
          commitment: "0xnewcommitment",
          circuitVersion: "v1",
        });

      expect(res.status).toBe(201);
      expect(res.body.recoveryPhrase).toBeUndefined();
      expect(res.body.factorId).toBe("new-zkpass");
    });
  });

  describe("POST /v1/factors/zkauth/enroll blocks when active", () => {
    it("should return 409 FACTOR_008 when an active zkauth factor exists", async () => {
      const { prisma } = await import("./db/prisma.js");
      const existing = {
        id: "old-zkauth",
        userId: "user-1",
        type: "zk_totp",
        status: "active",
      };
      (prisma.factor.findFirst as any).mockResolvedValue(existing);

      const res = await request(app)
        .post("/v1/factors/zkauth/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          merkleRoot: "0xnewroot",
          treeStorageUri: "ipfs://new",
          circuitVersion: "v1.0.0",
          totpSecret: "JBSWY3DPEHPK3PXP",
          otpauthUri: "otpauth://totp/Test:u@x?secret=JBSWY3DPEHPK3PXP",
          chainId: 10,
        });

      expect(res.status).toBe(409);
      expect(res.body.code).toBe("FACTOR_008");
      expect(prisma.factor.create).not.toHaveBeenCalled();
    });
  });

  describe("POST /v1/factors/zkauth/confirm", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app)
        .post("/v1/factors/zkauth/confirm")
        .send({ factorId: "00000000-0000-0000-0000-000000000000", token: "123456" });
      expect(res.status).toBe(401);
    });

    it("should return 422 for invalid token length", async () => {
      const res = await request(app)
        .post("/v1/factors/zkauth/confirm")
        .set("Authorization", "Bearer mock-token")
        .send({ factorId: "00000000-0000-0000-0000-000000000000", token: "12345" });
      expect(res.status).toBe(422);
    });
  });
});
