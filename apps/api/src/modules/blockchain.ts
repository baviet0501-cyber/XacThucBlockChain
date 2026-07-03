import { Router } from "express";
import { prisma } from "../db/prisma.js";
import { authGuard } from "../middleware/auth.js";
import { wrap } from "../middleware/async.js";
import { config } from "../config.js";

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

      const anchorMode = config.hasChainConfig
        ? "evm"
        : config.isStrictBlockchainMode
          ? "off"
          : "simulated";

      res.json({
        connected: anchorMode === "evm",
        chainId: null,
        blockNumber: null,
        anchorMode,
        contracts: [
          ...(config.auditContractAddress
            ? [{ name: "AuthAuditTrail", address: config.auditContractAddress }]
            : []),
          ...(config.merkleRootRegistryAddress
            ? [{ name: "MerkleRootRegistry", address: config.merkleRootRegistryAddress }]
            : []),
          ...(config.commitmentRegistryAddress
            ? [{ name: "CommitmentRegistry", address: config.commitmentRegistryAddress }]
            : []),
        ].map((c) => ({ ...c, deployed: true, verified: false })),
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
