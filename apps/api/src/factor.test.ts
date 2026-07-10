import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("./db/prisma.js", () => ({
  prisma: {
    user: { findUnique: vi.fn() },
    session: { findFirst: vi.fn() },
    factor: { findUnique: vi.fn(), findFirst: vi.fn(), create: vi.fn(), update: vi.fn(), findMany: vi.fn() },
    recoveryCode: { createMany: vi.fn() },
    merkleTreeCache: { upsert: vi.fn(), findUnique: vi.fn() },
    auditAnchor: { upsert: vi.fn() },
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
    allowDevStubs: true,
    chainId: 300,
    get zkpassProofMode() {
      return "stub";
    },
    hasChainConfig: false,
    get isStrictBlockchainMode() {
      return false;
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
    waitForTx: vi.fn(async () => ({ blockNumber: 1, status: "success" })),
    commitmentRegistry: {
      register: vi.fn(async () => null),
      revoke: vi.fn(async () => null),
      verify: vi.fn(async () => null),
    },
    merkleRootRegistry: {
      setRoot: vi.fn(async () => null),
      revokeRoot: vi.fn(async () => null),
      verifyActiveRoot: vi.fn(async () => null),
    },
  },
}));

vi.mock("./zkp/passwordless.js", async (importOriginal) => ({
  ...(await importOriginal()),
  hasVerificationKey: vi.fn(() => false),
}));

vi.mock("./zkp/zkauth-proof.js", () => ({
  verifyZkAuthGroth16Proof: vi.fn(async () => true),
}));

vi.mock("./security.js", async (importOriginal) => ({
  ...(await importOriginal()),
  signAccessToken: vi.fn(() => "mock-access-token"),
  signRefreshToken: vi.fn(() => "mock-refresh-token"),
  verifyAccessToken: vi.fn(() => ({ userId: "user-1", email: "u@test.com", roles: ["member"], sessionId: "session-1" })),
  verifyToken: vi.fn(() => ({ userId: "user-1", email: "u@test.com", roles: ["member"], sessionId: "session-1" })),
}));

vi.mock("qrcode", () => ({
  default: {
    toDataURL: vi.fn(async () => "data:image/png;base64,mock-qr"),
  },
}));

import request from "supertest";
import { createApp } from "./app.js";
import { chainClient } from "./modules/chain/client.js";
import { getStore } from "./store.js";
import { verifyZkAuthGroth16Proof } from "./zkp/zkauth-proof.js";

describe("Factor API", () => {
  let app: any;

  function describeLegacyDisabled(name: string, _obsoleteSuite: () => void) {
    const route = name.includes("totp/enroll") ? "/v1/factors/totp/enroll"
      : name.includes("totp/confirm") ? "/v1/factors/totp/confirm"
      : name.includes("zkpass") ? "/v1/factors/zkpass/enroll"
      : name.includes("zkauth/tree") ? "/v1/factors/zkauth/tree"
      : name.includes("zkauth/rotate") ? "/v1/factors/zkauth/rotate"
      : name.includes("zkauth/confirm") ? "/v1/factors/zkauth/confirm"
      : "/v1/factors/zkauth/enroll";
    describe(`${name} (wallet-MFA-only policy)`, () => {
      it("returns 410 without executing legacy enrollment or proof code", async () => {
        const response = name.startsWith("GET")
          ? await request(app).get(route)
          : await request(app).post(route).send({});
        expect(response.status).toBe(410);
        expect(response.body.error).toMatch(/wallet/i);
      });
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

  describe("GET /v1/factors", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app).get("/v1/factors");
      expect(res.status).toBe(401);
    });

    it("should exclude revoked factors from the list", async () => {
      const { prisma } = await import("./db/prisma.js");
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
      expect(JSON.stringify(capturedWhere.status)).not.toContain("revoked");
      expect(JSON.stringify(capturedWhere.status)).toContain("pending_chain_confirm");
      expect(JSON.stringify(capturedWhere.status)).toContain("pending_revoke");
      expect(JSON.stringify(capturedWhere.status)).toContain("chain_failed");
    });

    it("serializes only a wallet-bound boolean without leaking the internal binding id", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.factor.findMany as any).mockResolvedValue([
        {
          id: "bound-zkp",
          type: "zk_passwordless",
          status: "active",
          label: "wallet",
          walletBindingId: "internal-binding-id",
          confirmedAt: null,
          createdAt: new Date("2026-07-10T00:00:00.000Z"),
        },
        {
          id: "legacy-zkp",
          type: "zk_passwordless",
          status: "active",
          label: "legacy",
          walletBindingId: null,
          confirmedAt: null,
          createdAt: new Date("2026-07-10T00:00:00.000Z"),
        },
      ]);

      const response = await request(app)
        .get("/v1/factors")
        .set("Authorization", "Bearer mock-token");

      expect(response.status).toBe(200);
      expect(response.body.factors).toEqual([
        expect.objectContaining({ id: "bound-zkp", walletBound: true }),
        expect.objectContaining({ id: "legacy-zkp", walletBound: false }),
      ]);
      expect(JSON.stringify(response.body)).not.toContain("walletBindingId");
      expect(JSON.stringify(response.body)).not.toContain("internal-binding-id");
    });
  });

  describeLegacyDisabled("POST /v1/factors/totp/enroll", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app)
        .post("/v1/factors/totp/enroll")
        .send({});
      expect(res.status).toBe(401);
    });

    it("should return 409 FACTOR_008 when an active totp factor exists", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.user.findUnique as any).mockResolvedValue({ id: "user-1", email: "a@b.co" });
      (prisma.factor.findFirst as any).mockResolvedValue({
        id: "old-factor",
        userId: "user-1",
        type: "totp",
        status: "active",
      });

      const res = await request(app)
        .post("/v1/factors/totp/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({});

      expect(res.status).toBe(409);
      expect(res.body.code).toBe("FACTOR_008");
      expect(prisma.factor.create).not.toHaveBeenCalled();
    });

    it("should upsert a revoked totp factor", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.user.findUnique as any).mockResolvedValue({ id: "user-1", email: "a@b.co" });
      (prisma.factor.findFirst as any).mockResolvedValue({
        id: "old-factor",
        userId: "user-1",
        type: "totp",
        status: "revoked",
      });
      (prisma.factor.update as any).mockResolvedValue({
        id: "old-factor",
        userId: "user-1",
        type: "totp",
        status: "pending",
      });

      const res = await request(app)
        .post("/v1/factors/totp/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({});

      expect(res.status).toBe(201);
      expect(res.body.factorId).toBe("old-factor");
      expect(prisma.factor.create).not.toHaveBeenCalled();
      expect(prisma.factor.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: "old-factor" },
          data: expect.objectContaining({ status: "pending" }),
        })
      );
    });
  });

  describeLegacyDisabled("POST /v1/factors/totp/confirm", () => {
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

  describeLegacyDisabled("POST /v1/factors/zkpass/enroll", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app)
        .post("/v1/factors/zkpass/enroll")
        .send({ uid: "testuser", commitment: "0xabc", publicKey: "0xdef", circuitVersion: "v1" });
      expect(res.status).toBe(401);
    });

    it("should return 409 FACTOR_008 when an active zkpass factor exists", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.factor.findFirst as any)
        .mockResolvedValueOnce({
          id: "old-zkpass",
          userId: "user-1",
          type: "zk_passwordless",
          status: "active",
        })
        .mockResolvedValueOnce({
          id: "old-zkpass",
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

      expect(res.status).toBe(409);
      expect(res.body.code).toBe("FACTOR_008");
      expect(prisma.factor.create).not.toHaveBeenCalled();
    });

    it("should reject zkpass enroll in strict mode when proof mode is still stub", async () => {
      const { config } = await import("./config.js");
      vi.spyOn(config, "isStrictBlockchainMode", "get").mockReturnValue(true);
      vi.spyOn(config, "zkpassProofMode", "get").mockReturnValue("stub");

      const res = await request(app)
        .post("/v1/factors/zkpass/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          uid: "testuser",
          commitment: "0xnewcommitment",
          circuitVersion: "v1",
        });

      expect(res.status).toBe(503);
      expect(res.body.error).toContain("proof mode");
    });

    it("should reject zkpass enroll in real proof mode when circuitVersion is unsupported", async () => {
      const { config } = await import("./config.js");
      vi.spyOn(config, "isStrictBlockchainMode", "get").mockReturnValue(true);
      vi.spyOn(config, "zkpassProofMode", "get").mockReturnValue("real");

      const res = await request(app)
        .post("/v1/factors/zkpass/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          uid: "testuser",
          commitment: "1234567890",
          circuitVersion: "v0.9.0",
        });

      expect(res.status).toBe(400);
      expect(res.body.error).toContain("circuitVersion");
    });

    it("should reject hex stub commitment in real proof mode", async () => {
      const { config } = await import("./config.js");
      vi.spyOn(config, "zkpassProofMode", "get").mockReturnValue("real");

      const res = await request(app)
        .post("/v1/factors/zkpass/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          uid: "testuser",
          commitment: "0x" + "1".repeat(64),
          circuitVersion: "v1.0.0",
        });

      expect(res.status).toBe(400);
      expect(res.body.error).toContain("decimal field element");
    });

    it("should require verification key in real proof mode even when strict mode is off", async () => {
      const { config } = await import("./config.js");
      const { prisma } = await import("./db/prisma.js");
      vi.spyOn(config, "zkpassProofMode", "get").mockReturnValue("real");
      vi.spyOn(config, "isStrictBlockchainMode", "get").mockReturnValue(false);

      const res = await request(app)
        .post("/v1/factors/zkpass/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          uid: "testuser",
          commitment: "1234567890",
          circuitVersion: "v1.0.0",
        });

      expect(res.status).toBe(503);
      expect(res.body.error).toContain("verification key");
      expect(prisma.factor.create).not.toHaveBeenCalled();
    });

    it("should enroll when no existing factor and return no recoveryPhrase", async () => {
      const { prisma } = await import("./db/prisma.js");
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

    it("should allow same user to re-enroll revoked zkpass with same commitment", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.factor.findFirst as any)
        .mockResolvedValueOnce({
          id: "old-zkpass",
          userId: "user-1",
          type: "zk_passwordless",
          status: "revoked",
          commitment: "0xsamecommitment",
        })
        .mockResolvedValueOnce({
          id: "old-zkpass",
          userId: "user-1",
          type: "zk_passwordless",
          status: "revoked",
          commitment: "0xsamecommitment",
        });
      (prisma.factor.update as any).mockResolvedValue({
        id: "old-zkpass",
        userId: "user-1",
        type: "zk_passwordless",
        status: "active",
      });

      const res = await request(app)
        .post("/v1/factors/zkpass/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          uid: "b@gmail.com",
          commitment: "0xsamecommitment",
          circuitVersion: "v1",
        });

      expect(res.status).toBe(201);
      expect(res.body.factorId).toBe("old-zkpass");
      expect(prisma.factor.create).not.toHaveBeenCalled();
      expect(prisma.factor.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: "old-zkpass" },
        })
      );
    });

    it("should keep zkpass pending_chain_confirm until chain receipt succeeds", async () => {
      const { prisma } = await import("./db/prisma.js");
      vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
      (chainClient.commitmentRegistry.register as any).mockResolvedValue("0x" + "1".repeat(64));
      (chainClient.waitForTx as any).mockResolvedValue({ blockNumber: 1, status: "success" });
      (prisma.factor.findFirst as any).mockResolvedValue(null);
      (prisma.factor.create as any).mockResolvedValue({
        id: "new-zkpass",
        userId: "user-1",
        type: "zk_passwordless",
        status: "pending_chain_confirm",
      });
      (prisma.factor.update as any).mockResolvedValue({});

      const res = await request(app)
        .post("/v1/factors/zkpass/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          uid: "testuser",
          commitment: "0xnewcommitment",
          circuitVersion: "v1",
        });

      expect(res.status).toBe(201);
      expect(prisma.factor.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({ status: "pending_chain_confirm" }),
        })
      );
      expect(prisma.factor.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: "new-zkpass" },
          data: expect.objectContaining({ status: "active" }),
        })
      );
      expect(chainClient.commitmentRegistry.register).toHaveBeenCalledWith({
        commitment: "0xnewcommitment",
        uidHash: "ae5deb822e0d71992900471a7199d0d95b8e7c9d05c40a8245a281fd2c1d6684",
      });
    });

    it("should reconcile a chain_failed zkpass factor already active on-chain", async () => {
      const { prisma } = await import("./db/prisma.js");
      vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
      (chainClient.commitmentRegistry.verify as any).mockResolvedValue(true);
      (prisma.factor.findFirst as any)
        .mockResolvedValueOnce({
          id: "old-zkpass",
          userId: "user-1",
          type: "zk_passwordless",
          status: "chain_failed",
          commitment: "0xexisting",
        })
        .mockResolvedValueOnce({
          id: "old-zkpass",
          userId: "user-1",
          type: "zk_passwordless",
          status: "chain_failed",
          commitment: "0xexisting",
        });
      (prisma.factor.update as any).mockResolvedValue({
        id: "old-zkpass",
        userId: "user-1",
        type: "zk_passwordless",
        status: "pending_chain_confirm",
      });

      const res = await request(app)
        .post("/v1/factors/zkpass/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          uid: "testuser",
          commitment: "0xexisting",
          circuitVersion: "v1",
        });

      expect(res.status).toBe(201);
      expect(res.body.status).toBe("active");
      expect(chainClient.commitmentRegistry.register).not.toHaveBeenCalled();
      expect(prisma.factor.update).toHaveBeenLastCalledWith(
        expect.objectContaining({
          where: { id: "old-zkpass" },
          data: expect.objectContaining({ status: "active" }),
        })
      );
    });
  });

  describeLegacyDisabled("POST /v1/factors/zkauth/enroll", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app)
        .post("/v1/factors/zkauth/enroll")
        .send({
          merkleRoot: "0xroot",
          baseStep: Math.floor(Date.now() / 30000),
          circuitVersion: "v1.0.0",
        });
      expect(res.status).toBe(401);
    });

    it("should reject zkauth enrollment secrets and treeJson in request body", async () => {
      const { prisma } = await import("./db/prisma.js");

      const res = await request(app)
        .post("/v1/factors/zkauth/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          merkleRoot: "0xroot",
          baseStep: Math.floor(Date.now() / 30000),
          treeJson: "{\"root\":\"0xroot\",\"layers\":[]}",
          circuitVersion: "v1.0.0",
          totpSecret: "JBSWY3DPEHPK3PXP",
          otpauthUri: "otpauth://totp/Test:u@x?secret=JBSWY3DPEHPK3PXP",
        });

      expect(res.status).toBe(422);
      expect(JSON.stringify(res.body.details)).toContain("treeJson");
      expect(JSON.stringify(res.body.details)).toContain("totpSecret");
      expect(JSON.stringify(res.body.details)).toContain("otpauthUri");
      expect(prisma.factor.create).not.toHaveBeenCalled();
    });

    it("should reject client-supplied zkauth chainId", async () => {
      const { prisma } = await import("./db/prisma.js");

      const res = await request(app)
        .post("/v1/factors/zkauth/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          merkleRoot: "0xroot",
          baseStep: Math.floor(Date.now() / 30000),
          circuitVersion: "v1.0.0",
          chainId: 10,
        });

      expect(res.status).toBe(422);
      expect(JSON.stringify(res.body.details)).toContain("chainId");
      expect(prisma.factor.create).not.toHaveBeenCalled();
    });

    it("should create pending zkauth enrollment with confirmationNonce and no secret or tree persistence", async () => {
      const { prisma } = await import("./db/prisma.js");
      vi.spyOn(chainClient, "enabled", "get").mockReturnValue(false);
      (prisma.factor.findFirst as any).mockResolvedValue(null);
      (prisma.factor.create as any).mockResolvedValue({
        id: "00000000-0000-0000-0000-000000000010",
        userId: "user-1",
        type: "zk_totp",
        status: "pending",
      });

      const res = await request(app)
        .post("/v1/factors/zkauth/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          merkleRoot: "0xnewroot",
          baseStep: Math.floor(Date.now() / 30000),
          circuitVersion: "v1.0.0",
        });

      expect(res.status).toBe(201);
      expect(res.body.factorId).toBe("00000000-0000-0000-0000-000000000010");
      expect(res.body.status).toBe("pending");
      expect(res.body.confirmationNonce).toBeTypeOf("string");
      expect(res.body.secret).toBeUndefined();
      expect(res.body.otpauthUri).toBeUndefined();
      expect(res.body.treeJson).toBeUndefined();
      expect(prisma.factor.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            status: "pending",
            confirmedAt: null,
            merkleRoot: "0xnewroot",
            treeStorageUri: null,
            secretCiphertext: null,
            secretIv: null,
            secretTag: null,
            keySalt: null,
          }),
        })
      );
      expect(prisma.merkleTreeCache.upsert).not.toHaveBeenCalled();

      const stored = await getStore().get("zkauth:enroll:00000000-0000-0000-0000-000000000010");
      expect(stored).toContain("\"root\":\"0xnewroot\"");
      expect(stored).toContain("\"baseStep\":");
      expect(stored).toContain("\"confirmationNonce\":");
      expect(stored).not.toContain("layers");
      expect(stored).not.toContain("leaves");
    });

    it("should become pending after chain root succeeds, not active", async () => {
      const { prisma } = await import("./db/prisma.js");
      vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
      (chainClient.merkleRootRegistry.setRoot as any).mockResolvedValue("0x" + "9".repeat(64));
      (chainClient.waitForTx as any).mockResolvedValue({ blockNumber: 1, status: "success" });
      (prisma.factor.findFirst as any).mockResolvedValue(null);
      (prisma.factor.create as any).mockResolvedValue({
        id: "00000000-0000-0000-0000-000000000011",
        userId: "user-1",
        type: "zk_totp",
        status: "pending_chain_confirm",
      });
      (prisma.factor.update as any).mockResolvedValue({});

      const res = await request(app)
        .post("/v1/factors/zkauth/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          merkleRoot: "0xnewroot",
          baseStep: Math.floor(Date.now() / 30000),
          circuitVersion: "v1.0.0",
        });

      expect(res.status).toBe(201);
      expect(res.body.status).toBe("pending");
      expect(res.body.confirmationNonce).toBeTypeOf("string");
      expect(prisma.factor.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({ status: "pending_chain_confirm", confirmedAt: null }),
        })
      );
      expect(prisma.factor.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: "00000000-0000-0000-0000-000000000011" },
          data: expect.objectContaining({ status: "pending", confirmedAt: null }),
        })
      );
      expect(prisma.merkleTreeCache.upsert).not.toHaveBeenCalled();
    });

    it("should return 409 FACTOR_008 when an active zkauth factor exists", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.factor.findFirst as any).mockResolvedValue({
        id: "old-zkauth",
        userId: "user-1",
        type: "zk_totp",
        status: "active",
      });

      const res = await request(app)
        .post("/v1/factors/zkauth/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          merkleRoot: "0xnewroot",
          baseStep: Math.floor(Date.now() / 30000),
          circuitVersion: "v1.0.0",
        });

      expect(res.status).toBe(409);
      expect(res.body.code).toBe("FACTOR_008");
      expect(prisma.factor.create).not.toHaveBeenCalled();
    });

    it("should mark zkauth chain failure when anchoring tx fails", async () => {
      const { prisma } = await import("./db/prisma.js");
      vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
      (chainClient.merkleRootRegistry.setRoot as any).mockResolvedValue("0x" + "2".repeat(64));
      (chainClient.waitForTx as any).mockResolvedValue({ blockNumber: 1, status: "failed" });
      (prisma.factor.findFirst as any).mockResolvedValue(null);
      (prisma.factor.create as any).mockResolvedValue({
        id: "00000000-0000-0000-0000-000000000012",
        userId: "user-1",
        type: "zk_totp",
        status: "pending_chain_confirm",
      });
      (prisma.factor.update as any).mockResolvedValue({});

      const res = await request(app)
        .post("/v1/factors/zkauth/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          merkleRoot: "0xnewroot",
          baseStep: Math.floor(Date.now() / 30000),
          circuitVersion: "v1.0.0",
        });

      expect(res.status).toBe(502);
      expect(prisma.factor.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: "00000000-0000-0000-0000-000000000012" },
          data: expect.objectContaining({ status: "chain_failed", confirmedAt: null }),
        })
      );
      expect(prisma.merkleTreeCache.upsert).not.toHaveBeenCalled();
    });

    it("should reconcile a chain_failed zkauth factor whose root is already active on-chain", async () => {
      const { prisma } = await import("./db/prisma.js");
      vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
      (chainClient.merkleRootRegistry.verifyActiveRoot as any).mockResolvedValue(true);
      (prisma.factor.findFirst as any).mockResolvedValue({
        id: "old-zkauth",
        userId: "user-1",
        type: "zk_totp",
        status: "chain_failed",
        merkleRoot: "0xexistingroot",
      });
      (prisma.factor.update as any).mockResolvedValue({
        id: "old-zkauth",
        userId: "user-1",
        type: "zk_totp",
        status: "pending_chain_confirm",
      });

      const res = await request(app)
        .post("/v1/factors/zkauth/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          merkleRoot: "0xexistingroot",
          baseStep: Math.floor(Date.now() / 30000),
          circuitVersion: "v1.0.0",
        });

      expect(res.status).toBe(201);
      expect(res.body.status).toBe("pending");
      expect(chainClient.merkleRootRegistry.setRoot).not.toHaveBeenCalled();
      expect(prisma.factor.update).toHaveBeenLastCalledWith(
        expect.objectContaining({
          where: { id: "old-zkauth" },
          data: expect.objectContaining({ status: "pending" }),
        })
      );
    });
  });

  describeLegacyDisabled("GET /v1/factors/zkauth/tree", () => {
    it("should return zkauth metadata only for authenticated user", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.factor.findFirst as any).mockResolvedValue({
        id: "factor-zkauth",
        userId: "user-1",
        type: "zk_totp",
        status: "active",
        merkleRoot: "0xroot",
      });

      const res = await request(app)
        .get("/v1/factors/zkauth/tree")
        .set("Authorization", "Bearer mock-token");

      expect(res.status).toBe(200);
      expect(res.body.factorId).toBe("factor-zkauth");
      expect(res.body.merkleRoot).toBe("0xroot");
      expect(res.body.storageUri).toBeNull();
      expect(res.body.treeJson).toBeUndefined();
      expect(res.body.layers).toBeUndefined();
      expect(res.body.leaves).toBeUndefined();
      expect(prisma.merkleTreeCache.findUnique).not.toHaveBeenCalled();
    });
  });

  describeLegacyDisabled("POST /v1/factors/zkauth/rotate", () => {
    it("should return 400 and not upsert raw treeJson", async () => {
      const { prisma } = await import("./db/prisma.js");

      const res = await request(app)
        .post("/v1/factors/zkauth/rotate")
        .set("Authorization", "Bearer mock-token")
        .send({
          merkleRoot: "0xnextroot",
          treeStorageUri: "local:next-root",
          treeJson: "{\"root\":\"0xnextroot\",\"layers\":[]}",
        });

      expect(res.status).toBe(400);
      expect(res.body.error).toBe("zkAuth rotation requires re-enrollment");
      expect(prisma.factor.findFirst).not.toHaveBeenCalled();
      expect(prisma.factor.update).not.toHaveBeenCalled();
      expect(prisma.merkleTreeCache.upsert).not.toHaveBeenCalled();
    });
  });

  describeLegacyDisabled("POST /v1/factors/zkauth/confirm", () => {
    const validProof = {
      pi_a: ["1", "2"],
      pi_b: [["1", "2"], ["3", "4"]],
      pi_c: ["1", "2"],
      pub_signals: ["nullifier", "0xroot", "123", "nonce"],
    };

    it("should return 401 without auth", async () => {
      const res = await request(app)
        .post("/v1/factors/zkauth/confirm")
        .send({ factorId: "00000000-0000-0000-0000-000000000000", timestep: 123, proof: validProof });
      expect(res.status).toBe(401);
    });

    it("should reject token-only confirm", async () => {
      const { prisma } = await import("./db/prisma.js");

      const res = await request(app)
        .post("/v1/factors/zkauth/confirm")
        .set("Authorization", "Bearer mock-token")
        .send({ factorId: "00000000-0000-0000-0000-000000000000", token: "123456" });

      expect(res.status).toBe(422);
      expect(prisma.factor.update).not.toHaveBeenCalled();
      expect(prisma.recoveryCode.createMany).not.toHaveBeenCalled();
    });

    it("should fail without proof", async () => {
      const { prisma } = await import("./db/prisma.js");

      const res = await request(app)
        .post("/v1/factors/zkauth/confirm")
        .set("Authorization", "Bearer mock-token")
        .send({ factorId: "00000000-0000-0000-0000-000000000000", timestep: 123 });

      expect(res.status).toBe(422);
      expect(prisma.factor.update).not.toHaveBeenCalled();
      expect(prisma.recoveryCode.createMany).not.toHaveBeenCalled();
    });

    it("should activate zkauth with mocked verifier and valid stored nonce", async () => {
      const { prisma } = await import("./db/prisma.js");
      const factorId = "550e8400-e29b-41d4-a716-446655440020";
      await getStore().set(
        `zkauth:enroll:${factorId}`,
        JSON.stringify({ factorId, root: "0xroot", baseStep: 120, confirmationNonce: "nonce" }),
        60_000
      );
      (prisma.factor.findUnique as any).mockResolvedValue({
        id: factorId,
        userId: "user-1",
        type: "zk_totp",
        status: "pending",
        merkleRoot: "0xroot",
      });
      (prisma.factor.update as any).mockResolvedValue({});
      (prisma.recoveryCode.createMany as any).mockResolvedValue({});
      (verifyZkAuthGroth16Proof as any).mockResolvedValue(true);

      const res = await request(app)
        .post("/v1/factors/zkauth/confirm")
        .set("Authorization", "Bearer mock-token")
        .send({ factorId, timestep: 123, proof: validProof });

      expect(res.status).toBe(200);
      expect(res.body.status).toBe("active");
      expect(res.body.recoveryCodes).toHaveLength(8);
      expect(verifyZkAuthGroth16Proof).toHaveBeenCalledWith(validProof, "0xroot", 123, "nonce");
      expect(prisma.factor.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: factorId },
          data: expect.objectContaining({ status: "active", confirmedAt: expect.any(Date), lastUsedStep: 123 }),
        })
      );
      expect(prisma.recoveryCode.createMany).toHaveBeenCalled();
      expect(await getStore().get(`zkauth:enroll:${factorId}`)).toBeNull();
    });
  });

  describe("DELETE /v1/factors/:id", () => {
    it("should return 401 without auth", async () => {
      const res = await request(app)
        .delete("/v1/factors/00000000-0000-0000-0000-000000000000");
      expect(res.status).toBe(401);
    });

    it("should revert pending_revoke back to active if on-chain revoke fails", async () => {
      const { prisma } = await import("./db/prisma.js");
      vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
      (chainClient.commitmentRegistry.revoke as any).mockResolvedValue("0x" + "3".repeat(64));
      (chainClient.waitForTx as any).mockResolvedValue({ blockNumber: 1, status: "failed" });
      (prisma.factor.findUnique as any).mockResolvedValue({
        id: "00000000-0000-0000-0000-000000000000",
        userId: "user-1",
        type: "zk_passwordless",
        status: "active",
        commitment: "0xabc",
      });
      (prisma.factor.update as any).mockResolvedValue({});

      const res = await request(app)
        .delete("/v1/factors/00000000-0000-0000-0000-000000000000")
        .set("Authorization", "Bearer mock-token");

      expect(res.status).toBe(502);
      expect(prisma.factor.update).toHaveBeenNthCalledWith(
        1,
        expect.objectContaining({
          where: { id: "00000000-0000-0000-0000-000000000000" },
          data: expect.objectContaining({ status: "pending_revoke" }),
        })
      );
      expect(prisma.factor.update).toHaveBeenNthCalledWith(
        2,
        expect.objectContaining({
          where: { id: "00000000-0000-0000-0000-000000000000" },
          data: expect.objectContaining({ status: "active" }),
        })
      );
    });

    it("should finalize revoke when receipt times out but commitment is inactive on-chain", async () => {
      const { prisma } = await import("./db/prisma.js");
      vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
      (chainClient.commitmentRegistry.revoke as any).mockResolvedValue("0x" + "4".repeat(64));
      (chainClient.waitForTx as any).mockResolvedValue(null);
      (chainClient.commitmentRegistry.verify as any).mockResolvedValue(false);
      (prisma.factor.findUnique as any).mockResolvedValue({
        id: "00000000-0000-0000-0000-000000000001",
        userId: "user-1",
        type: "zk_passwordless",
        status: "active",
        commitment: "0xabc",
      });
      (prisma.factor.update as any).mockResolvedValue({});

      const res = await request(app)
        .delete("/v1/factors/00000000-0000-0000-0000-000000000001")
        .set("Authorization", "Bearer mock-token");

      expect(res.status).toBe(200);
      expect(prisma.factor.update).toHaveBeenLastCalledWith(
        expect.objectContaining({
          where: { id: "00000000-0000-0000-0000-000000000001" },
          data: expect.objectContaining({ status: "revoked" }),
        })
      );
    });
  });
});
