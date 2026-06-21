import { Router, Request, Response, NextFunction } from "express";
import { prisma } from "../db/prisma.js";
import { authGuard } from "../middleware/auth.js";
import { config } from "../config.js";

const wrap =
  (fn: (req: Request, res: Response, next: NextFunction) => Promise<void>) =>
  (req: Request, res: Response, next: NextFunction) =>
    fn(req, res, next).catch(next);

export function registerBlockchainRoutes(router: Router): Router {
  // ── Blockchain status ────────────────────────────
  router.get(
    "/blockchain/status",
    authGuard,
    wrap(async (req, res) => {
      const isAdmin = req.user?.roles?.includes("admin") || req.user?.roles?.includes("owner");
      if (!isAdmin) {
        res.status(403).json({ error: "Admin access required" });
        return;
      }

      // Build contract list from known addresses
      const knownContracts: Array<{ name: string; address: string }> = [];

      if (config.auditContractAddress) {
        knownContracts.push({
          name: "AuthAuditTrail",
          address: config.auditContractAddress,
        });
      }
      if (config.merkleRootRegistryAddress) {
        knownContracts.push({
          name: "MerkleRootRegistry",
          address: config.merkleRootRegistryAddress,
        });
      }

      // Try to read chain ID from RPC
      let chainId: number | null = null;
      if (config.rpcUrl) {
        try {
          const response = await fetch(config.rpcUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              jsonrpc: "2.0",
              method: "eth_chainId",
              params: [],
              id: 1,
            }),
          });
          const data: any = await response.json();
          if (data.result) {
            chainId = Number(BigInt(data.result));
          }
        } catch {
          // RPC not available
        }
      }

      const anchorMode = config.rpcUrl && config.privateKey && config.auditContractAddress
        ? "evm"
        : "simulated";

      const contracts = knownContracts.map((c) => ({
        ...c,
        deployed: true,
        verified: false,
      }));

      res.json({
        connected: anchorMode === "evm",
        chainId: null,
        blockNumber: null,
        anchorMode,
        contracts,
      });
    })
  );

  // ── List contracts ───────────────────────────────
  router.get(
    "/blockchain/contracts",
    authGuard,
    wrap(async (req, res) => {
      const contracts = await prisma.contractState.findMany({
        orderBy: { createdAt: "desc" },
      });

      res.json({ contracts });
    })
  );

  return router;
}
