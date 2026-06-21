import { Router, Request, Response, NextFunction } from "express";
import { checkDatabaseConnection } from "../db/prisma.js";
import { getStore, getStoreType } from "../store.js";
import { config } from "../config.js";

const wrap =
  (fn: (req: Request, res: Response, next: NextFunction) => Promise<void>) =>
  (req: Request, res: Response, next: NextFunction) =>
    fn(req, res, next).catch(next);

export function registerHealthRoutes(router: Router): Router {
  router.get(
    "/health",
    wrap(async (req, res) => {
      const dbConnected = await checkDatabaseConnection();
      const storeType = getStoreType();
      const blockchainConfigured = !!(config.rpcUrl && config.auditContractAddress);

      const status = dbConnected ? "ok" : "degraded";

      res.json({
        status,
        timestamp: new Date().toISOString(),
        database: dbConnected ? "connected" : "disconnected",
        redis: storeType === "redis" ? "connected" : "memory",
        blockchain: blockchainConfigured ? "connected" : "simulated",
      });
    })
  );

  return router;
}
