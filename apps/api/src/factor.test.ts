import { describe, it, expect, vi, beforeEach } from "vitest";

vi.mock("./db/prisma.js", () => ({
  prisma: {
    user: { findUnique: vi.fn() },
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
    zkpassProofMode: "stub",
    hasChainConfig: false,
    isStrictBlockchainMode: false,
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
    },
    merkleRootRegistry: {
      setRoot: vi.fn(async () => null),
      revokeRoot: vi.fn(async () => null),
    },
  },
}));

vi.mock("./security.js", async (importOriginal) => ({
  ...(await importOriginal()),
  signAccessToken: vi.fn(() => "mock-access-token"),
  signRefreshToken: vi.fn(() => "mock-refresh-token"),
  verifyAccessToken: vi.fn(() => ({ userId: "user-1" })),
  verifyToken: vi.fn(() => ({ userId: "user-1" })),
}));

vi.mock("qrcode", () => ({
  default: {
    toDataURL: vi.fn(async () => "data:image/png;base64,mock-qr"),
  },
}));

import request from "supertest";
import { createApp } from "./app.js";
import { chainClient } from "./modules/chain/client.js";

describe("Factor API", () => {
  let app: any;

  beforeEach(() => {
    vi.restoreAllMocks();
    vi.clearAllMocks();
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
  });

  describe("POST /v1/factors/totp/enroll", () => {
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
          commitment: "0xnewcommitment",
          circuitVersion: "v0.9.0",
        });

      expect(res.status).toBe(400);
      expect(res.body.error).toContain("circuitVersion");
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

    it("should mark zkauth chain failure when anchoring tx fails", async () => {
      const { prisma } = await import("./db/prisma.js");
      vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
      (chainClient.merkleRootRegistry.setRoot as any).mockResolvedValue("0x" + "2".repeat(64));
      (chainClient.waitForTx as any).mockResolvedValue({ blockNumber: 1, status: "failed" });
      (prisma.factor.findFirst as any).mockResolvedValue(null);
      (prisma.factor.create as any).mockResolvedValue({
        id: "new-zkauth",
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
          treeStorageUri: "ipfs://new",
          circuitVersion: "v1.0.0",
          totpSecret: "JBSWY3DPEHPK3PXP",
          otpauthUri: "otpauth://totp/Test:u@x?secret=JBSWY3DPEHPK3PXP",
          chainId: 10,
        });

      expect(res.status).toBe(502);
      expect(prisma.factor.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: "new-zkauth" },
          data: expect.objectContaining({ status: "chain_failed" }),
        })
      );
    });

    it("should persist zkauth treeJson into cache for recovery", async () => {
      const { prisma } = await import("./db/prisma.js");
      vi.spyOn(chainClient, "enabled", "get").mockReturnValue(false);
      (prisma.factor.findFirst as any).mockResolvedValue(null);
      (prisma.factor.create as any).mockResolvedValue({
        id: "new-zkauth",
        userId: "user-1",
        type: "zk_totp",
        status: "pending",
      });
      (prisma.merkleTreeCache.upsert as any).mockResolvedValue({});

      const res = await request(app)
        .post("/v1/factors/zkauth/enroll")
        .set("Authorization", "Bearer mock-token")
        .send({
          merkleRoot: "0xnewroot",
          treeStorageUri: "local:root",
          treeJson: "{\"root\":\"0xnewroot\",\"layers\":[]}",
          circuitVersion: "v1.0.0",
          totpSecret: "JBSWY3DPEHPK3PXP",
          otpauthUri: "otpauth://totp/Test:u@x?secret=JBSWY3DPEHPK3PXP",
          chainId: 10,
        });

      expect(res.status).toBe(201);
      expect(prisma.merkleTreeCache.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          update: expect.objectContaining({ treeJson: "{\"root\":\"0xnewroot\",\"layers\":[]}" }),
          create: expect.objectContaining({ treeJson: "{\"root\":\"0xnewroot\",\"layers\":[]}" }),
        })
      );
    });
  });

  describe("GET /v1/factors/zkauth/tree", () => {
    it("should return cached zkauth tree for authenticated user", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.factor.findFirst as any).mockResolvedValue({
        id: "factor-zkauth",
        userId: "user-1",
        type: "zk_totp",
        status: "active",
      });
      (prisma.merkleTreeCache.findUnique as any).mockResolvedValue({
        factorId: "factor-zkauth",
        root: "0xroot",
        treeJson: "{\"root\":\"0xroot\",\"layers\":[]}",
        storageUri: "local:root",
      });

      const res = await request(app)
        .get("/v1/factors/zkauth/tree")
        .set("Authorization", "Bearer mock-token");

      expect(res.status).toBe(200);
      expect(res.body.factorId).toBe("factor-zkauth");
      expect(res.body.merkleRoot).toBe("0xroot");
      expect(res.body.treeJson).toContain("\"root\":\"0xroot\"");
    });
  });

  describe("POST /v1/factors/zkauth/rotate", () => {
    it("should return 404 when no active zkauth factor exists", async () => {
      const { prisma } = await import("./db/prisma.js");
      (prisma.factor.findFirst as any).mockResolvedValue(null);

      const res = await request(app)
        .post("/v1/factors/zkauth/rotate")
        .set("Authorization", "Bearer mock-token")
        .send({
          merkleRoot: "0xnextroot",
          treeStorageUri: "local:next-root",
          treeJson: "{\"root\":\"0xnextroot\",\"layers\":[]}",
          chainId: 10,
        });

      expect(res.status).toBe(404);
      expect(res.body.code).toBe("FACTOR_001");
    });

    it("should rotate active zkauth factor without chain anchoring when chain is disabled", async () => {
      const { prisma } = await import("./db/prisma.js");
      vi.spyOn(chainClient, "enabled", "get").mockReturnValue(false);
      (prisma.factor.findFirst as any).mockResolvedValue({
        id: "factor-zkauth",
        userId: "user-1",
        type: "zk_totp",
        status: "active",
        merkleRoot: "0xoldroot",
        treeStorageUri: "local:old-root",
      });
      (prisma.merkleTreeCache.findUnique as any).mockResolvedValue({
        factorId: "factor-zkauth",
        root: "0xoldroot",
        treeJson: "{\"root\":\"0xoldroot\",\"layers\":[]}",
        storageUri: "local:old-root",
      });
      (prisma.factor.update as any).mockResolvedValue({});
      (prisma.merkleTreeCache.upsert as any).mockResolvedValue({});

      const res = await request(app)
        .post("/v1/factors/zkauth/rotate")
        .set("Authorization", "Bearer mock-token")
        .send({
          merkleRoot: "0xnextroot",
          treeStorageUri: "local:next-root",
          treeJson: "{\"root\":\"0xnextroot\",\"layers\":[]}",
          chainId: 10,
        });

      expect(res.status).toBe(200);
      expect(res.body.factorId).toBe("factor-zkauth");
      expect(res.body.status).toBe("active");
      expect(prisma.factor.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: "factor-zkauth" },
          data: expect.objectContaining({
            status: "active",
            merkleRoot: "0xnextroot",
            treeStorageUri: "local:next-root",
          }),
        })
      );
      expect(prisma.merkleTreeCache.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          update: expect.objectContaining({
            root: "0xnextroot",
            treeJson: "{\"root\":\"0xnextroot\",\"layers\":[]}",
            storageUri: "local:next-root",
          }),
        })
      );
    });

    it("should return active after chain receipt succeeds", async () => {
      const { prisma } = await import("./db/prisma.js");
      vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
      (chainClient.merkleRootRegistry.setRoot as any).mockResolvedValue("0x" + "4".repeat(64));
      (chainClient.waitForTx as any).mockResolvedValue({ blockNumber: 1, status: "success" });
      (prisma.factor.findFirst as any).mockResolvedValue({
        id: "factor-zkauth",
        userId: "user-1",
        type: "zk_totp",
        status: "active",
        merkleRoot: "0xoldroot",
        treeStorageUri: "local:old-root",
      });
      (prisma.merkleTreeCache.findUnique as any).mockResolvedValue({
        factorId: "factor-zkauth",
        root: "0xoldroot",
        treeJson: "{\"root\":\"0xoldroot\",\"layers\":[]}",
        storageUri: "local:old-root",
      });
      (prisma.factor.update as any).mockResolvedValue({});
      (prisma.merkleTreeCache.upsert as any).mockResolvedValue({});

      const res = await request(app)
        .post("/v1/factors/zkauth/rotate")
        .set("Authorization", "Bearer mock-token")
        .send({
          merkleRoot: "0xnextroot",
          treeStorageUri: "local:next-root",
          treeJson: "{\"root\":\"0xnextroot\",\"layers\":[]}",
          chainId: 10,
        });

      expect(res.status).toBe(200);
      expect(res.body.status).toBe("active");
      expect(chainClient.merkleRootRegistry.setRoot).toHaveBeenCalledWith({
        root: "0xnextroot",
      });
      expect(prisma.factor.update).toHaveBeenNthCalledWith(
        1,
        expect.objectContaining({
          where: { id: "factor-zkauth" },
          data: expect.objectContaining({ status: "pending_chain_confirm" }),
        })
      );
      expect(prisma.factor.update).toHaveBeenNthCalledWith(
        2,
        expect.objectContaining({
          where: { id: "factor-zkauth" },
          data: expect.objectContaining({ status: "active" }),
        })
      );
    });

    it("should restore previous zkauth tree when chain anchoring fails", async () => {
      const { prisma } = await import("./db/prisma.js");
      vi.spyOn(chainClient, "enabled", "get").mockReturnValue(true);
      (chainClient.merkleRootRegistry.setRoot as any).mockResolvedValue("0x" + "5".repeat(64));
      (chainClient.waitForTx as any).mockResolvedValue({ blockNumber: 1, status: "failed" });
      (prisma.factor.findFirst as any).mockResolvedValue({
        id: "factor-zkauth",
        userId: "user-1",
        type: "zk_totp",
        status: "active",
        merkleRoot: "0xoldroot",
        treeStorageUri: "local:old-root",
      });
      (prisma.merkleTreeCache.findUnique as any).mockResolvedValue({
        factorId: "factor-zkauth",
        root: "0xoldroot",
        treeJson: "{\"root\":\"0xoldroot\",\"layers\":[]}",
        storageUri: "local:old-root",
      });
      (prisma.factor.update as any).mockResolvedValue({});
      (prisma.merkleTreeCache.upsert as any).mockResolvedValue({});

      const res = await request(app)
        .post("/v1/factors/zkauth/rotate")
        .set("Authorization", "Bearer mock-token")
        .send({
          merkleRoot: "0xnextroot",
          treeStorageUri: "local:next-root",
          treeJson: "{\"root\":\"0xnextroot\",\"layers\":[]}",
          chainId: 10,
        });

      expect(res.status).toBe(502);
      expect(prisma.factor.update).toHaveBeenNthCalledWith(
        2,
        expect.objectContaining({
          where: { id: "factor-zkauth" },
          data: expect.objectContaining({
            status: "active",
            merkleRoot: "0xoldroot",
            treeStorageUri: "local:old-root",
          }),
        })
      );
      expect(prisma.merkleTreeCache.upsert).toHaveBeenNthCalledWith(
        2,
        expect.objectContaining({
          update: expect.objectContaining({
            root: "0xoldroot",
            treeJson: "{\"root\":\"0xoldroot\",\"layers\":[]}",
            storageUri: "local:old-root",
          }),
        })
      );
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
  });
});
