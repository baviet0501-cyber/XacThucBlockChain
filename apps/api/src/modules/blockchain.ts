import { Router } from "express";
import { prisma } from "../db/prisma.js";
import { authGuard } from "../middleware/auth.js";
import { wrap } from "../middleware/async.js";
import { config } from "../config.js";
import { chainClient } from "./chain/client.js";

function isAdmin(req: { user?: { roles?: string[] } }) {
  return req.user?.roles?.includes("admin") || req.user?.roles?.includes("owner");
}

function requireAdmin(req: { user?: { roles?: string[] } }, res: { status: (code: number) => { json: (body: unknown) => void } }) {
  if (isAdmin(req)) return true;
  res.status(403).json({ error: "Admin access required" });
  return false;
}

export function registerBlockchainRoutes(router: Router): Router {
  // ── Blockchain status ────────────────────────────
  router.get(
    "/blockchain/status",
    authGuard,
    wrap(async (req, res) => {
      if (!requireAdmin(req, res)) return;

      const anchorMode = chainClient.enabled
        ? "evm"
        : config.isStrictBlockchainMode
          ? "off"
          : "simulated";
      let chainId: number | null = null;
      let blockNumber: number | null = null;
      if (anchorMode === "evm") {
        [chainId, blockNumber] = await Promise.all([
          chainClient.getChainId(),
          chainClient.getBlockNumber(),
        ]);
      }
      const connected = anchorMode === "evm" && chainId === config.chainId && blockNumber !== null;
      const configuredContracts = [
        ...(config.auditContractAddress
          ? [{ name: "AuthAuditTrail", address: config.auditContractAddress }]
          : []),
        ...(config.merkleRootRegistryAddress
          ? [{ name: "MerkleRootRegistry", address: config.merkleRootRegistryAddress }]
          : []),
        ...(config.commitmentRegistryAddress
          ? [{ name: "CommitmentRegistry", address: config.commitmentRegistryAddress }]
          : []),
      ];
      const deployed = connected
        ? await Promise.all(
            configuredContracts.map((contract) => chainClient.hasContractCode(contract.address))
          )
        : configuredContracts.map(() => false);

      res.json({
        connected,
        chainId,
        blockNumber,
        anchorMode,
        contracts: configuredContracts.map((contract, index) => ({
          ...contract,
          deployed: deployed[index],
          verified: false,
        })),
      });
    })
  );

  // ── List contracts ───────────────────────────────
  router.get(
    "/blockchain/contracts",
    authGuard,
    wrap(async (req, res) => {
      if (!requireAdmin(req, res)) return;

      const contracts = await prisma.contractState.findMany({
        orderBy: { createdAt: "desc" },
      });

      res.json({ contracts });
    })
  );

  return router;
}
