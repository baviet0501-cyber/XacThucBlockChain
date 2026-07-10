import express, { Router } from "express";
import request from "supertest";
import { beforeEach, describe, expect, it, vi } from "vitest";

const runtime = vi.hoisted(() => ({
  enabled: true,
  strict: true,
}));

const chainMocks = vi.hoisted(() => ({
  getChainId: vi.fn(),
  getBlockNumber: vi.fn(),
  hasContractCode: vi.fn(),
}));

vi.mock("./config.js", () => ({
  config: {
    get isStrictBlockchainMode() {
      return runtime.strict;
    },
    chainId: 300,
    auditContractAddress: "0x0000000000000000000000000000000000000001",
    merkleRootRegistryAddress: "0x0000000000000000000000000000000000000002",
    commitmentRegistryAddress: "0x0000000000000000000000000000000000000003",
  },
}));

vi.mock("./modules/chain/client.js", () => ({
  chainClient: {
    get enabled() {
      return runtime.enabled;
    },
    ...chainMocks,
  },
}));

vi.mock("./db/prisma.js", () => ({
  checkDatabaseConnection: vi.fn(async () => true),
  prisma: {
    contractState: {
      findMany: vi.fn(async () => []),
    },
  },
}));

vi.mock("./store.js", () => ({
  getStoreType: vi.fn(() => "memory"),
}));

vi.mock("./middleware/auth.js", () => ({
  authGuard: (req: express.Request, _res: express.Response, next: express.NextFunction) => {
    req.user = {
      userId: "admin-1",
      email: "admin@test.local",
      roles: ["admin"],
      sessionId: "session-1",
    };
    next();
  },
}));

import { registerBlockchainRoutes } from "./modules/blockchain.js";
import { registerHealthRoutes } from "./modules/health.js";

function createTestApp() {
  const app = express();
  const router = Router();
  registerHealthRoutes(router);
  registerBlockchainRoutes(router);
  app.use("/v1", router);
  return app;
}

describe("truthful blockchain status", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    runtime.enabled = true;
    runtime.strict = true;
    chainMocks.getChainId.mockResolvedValue(300);
    chainMocks.getBlockNumber.mockResolvedValue(12345);
    chainMocks.hasContractCode.mockResolvedValue(true);
  });

  it("reports strict health as degraded when live RPC checks fail", async () => {
    chainMocks.getChainId.mockResolvedValue(null);
    chainMocks.getBlockNumber.mockResolvedValue(null);

    const response = await request(createTestApp()).get("/v1/health");

    expect(response.status).toBe(200);
    expect(response.body).toMatchObject({
      status: "degraded",
      blockchain: "disconnected",
    });
    expect(chainMocks.getChainId).toHaveBeenCalledOnce();
    expect(chainMocks.getBlockNumber).toHaveBeenCalledOnce();
  });

  it("keeps simulated health healthy without making RPC calls", async () => {
    runtime.enabled = false;
    runtime.strict = false;

    const response = await request(createTestApp()).get("/v1/health");

    expect(response.status).toBe(200);
    expect(response.body).toMatchObject({
      status: "ok",
      blockchain: "simulated",
    });
    expect(chainMocks.getChainId).not.toHaveBeenCalled();
    expect(chainMocks.getBlockNumber).not.toHaveBeenCalled();
  });

  it("checks bytecode at each configured contract address", async () => {
    chainMocks.hasContractCode
      .mockResolvedValueOnce(true)
      .mockResolvedValueOnce(false)
      .mockResolvedValueOnce(true);

    const response = await request(createTestApp()).get("/v1/blockchain/status");

    expect(response.status).toBe(200);
    expect(response.body).toMatchObject({
      connected: true,
      chainId: 300,
      blockNumber: 12345,
      anchorMode: "evm",
    });
    expect(response.body.contracts).toEqual([
      expect.objectContaining({ name: "AuthAuditTrail", deployed: true }),
      expect.objectContaining({ name: "MerkleRootRegistry", deployed: false }),
      expect.objectContaining({ name: "CommitmentRegistry", deployed: true }),
    ]);
    expect(chainMocks.hasContractCode).toHaveBeenNthCalledWith(
      1,
      "0x0000000000000000000000000000000000000001"
    );
    expect(chainMocks.hasContractCode).toHaveBeenNthCalledWith(
      2,
      "0x0000000000000000000000000000000000000002"
    );
    expect(chainMocks.hasContractCode).toHaveBeenNthCalledWith(
      3,
      "0x0000000000000000000000000000000000000003"
    );
  });

  it("does not inspect contracts on a mismatched chain", async () => {
    chainMocks.getChainId.mockResolvedValue(11155111);

    const response = await request(createTestApp()).get("/v1/blockchain/status");

    expect(response.status).toBe(200);
    expect(response.body.connected).toBe(false);
    expect(response.body.chainId).toBe(11155111);
    expect(response.body.contracts).toEqual(
      expect.arrayContaining([expect.objectContaining({ deployed: false })])
    );
    expect(chainMocks.hasContractCode).not.toHaveBeenCalled();
  });
});
