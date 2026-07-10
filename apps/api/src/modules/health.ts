import { Router } from "express";
import { checkDatabaseConnection } from "../db/prisma.js";
import { wrap } from "../middleware/async.js";
import { getStoreType } from "../store.js";
import { config } from "../config.js";
import { chainClient } from "./chain/client.js";

export function registerHealthRoutes(router: Router): Router {
  router.get(
    "/health",
    wrap(async (req, res) => {
      const dbConnected = await checkDatabaseConnection();
      const storeType = getStoreType();
      let blockchain: "connected" | "simulated" | "disconnected";

      if (!chainClient.enabled) {
        blockchain = config.isStrictBlockchainMode ? "disconnected" : "simulated";
      } else {
        const [chainId, blockNumber] = await Promise.all([
          chainClient.getChainId(),
          chainClient.getBlockNumber(),
        ]);
        blockchain = chainId === config.chainId && blockNumber !== null
          ? "connected"
          : "disconnected";
      }

      res.json({
        status: dbConnected && blockchain !== "disconnected" ? "ok" : "degraded",
        timestamp: new Date().toISOString(),
        database: dbConnected ? "connected" : "disconnected",
        redis: storeType === "redis" ? "connected" : "memory",
        blockchain,
      });
    })
  );

  return router;
}
