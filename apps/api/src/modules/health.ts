import { Router } from "express";
import { checkDatabaseConnection } from "../db/prisma.js";
import { wrap } from "../middleware/async.js";
import { getStoreType } from "../store.js";
import { config } from "../config.js";

export function registerHealthRoutes(router: Router): Router {
  router.get(
    "/health",
    wrap(async (req, res) => {
      const dbConnected = await checkDatabaseConnection();
      const storeType = getStoreType();

      res.json({
        status: dbConnected ? "ok" : "degraded",
        timestamp: new Date().toISOString(),
        database: dbConnected ? "connected" : "disconnected",
        redis: storeType === "redis" ? "connected" : "memory",
        blockchain: config.hasChainConfig
          ? "connected"
          : config.isStrictBlockchainMode
            ? "disconnected"
            : "simulated",
      });
    })
  );

  return router;
}
