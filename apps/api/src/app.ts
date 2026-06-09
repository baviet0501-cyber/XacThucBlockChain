import cors from "cors";
import express from "express";
import helmet from "helmet";
import type { BlockchainAuditService } from "./blockchain.js";
import type { Config } from "./runtime-types.js";
import type { PrismaClientInstance } from "./db/prisma.js";
import type { RateStore } from "./db/redis.js";
import { AuditService } from "./modules/audit.js";
import { AuthService, registerAuthRoutes } from "./modules/auth.js";
import { AppError } from "./shared/errors.js";
import { errorMiddleware, requestIdMiddleware } from "./shared/http.js";

type AppOptions = {
  prisma: PrismaClientInstance;
  redis: RateStore;
  blockchain: BlockchainAuditService;
  config: Config;
};

const createCorsOrigin = (webOrigin: string) => {
  const allowedOrigins = new Set(webOrigin.split(",").map((origin) => origin.trim()).filter(Boolean));
  const isLocalDevOrigin = (origin: string) => /^http:\/\/(localhost|127\.0\.0\.1):\d+$/.test(origin);

  return (origin: string | undefined, callback: (error: Error | null, allow?: boolean) => void) => {
    if (!origin || allowedOrigins.has(origin) || isLocalDevOrigin(origin)) {
      callback(null, true);
      return;
    }

    callback(new AppError("origin_not_allowed", "Origin is not allowed by CORS.", 403));
  };
};

const rateLimitMiddleware = (redis: RateStore): express.RequestHandler => async (req, _res, next) => {
  if (req.path === "/health") {
    next();
    return;
  }

  try {
    const key = `rate:${req.ip}:${req.method}:${req.path}`;
    const count = await redis.increment(key, 60);

    if (count > 300) {
      next(new AppError("rate_limited", "Quá nhiều yêu cầu. Vui lòng thử lại sau.", 429));
      return;
    }
  } catch {
    // Redis is part of the target dev stack; a temporary outage should not hide API behavior in local demos.
  }

  next();
};

export const createApp = ({ prisma, redis, blockchain, config }: AppOptions) => {
  const app = express();
  const router = express.Router();
  const audit = new AuditService(prisma, blockchain);
  const auth = new AuthService(prisma, audit, redis, config);

  app.use(helmet());
  app.use(cors({ origin: createCorsOrigin(config.webOrigin), credentials: false }));
  app.use(express.json({ limit: "1mb" }));
  app.use(requestIdMiddleware);
  app.use(rateLimitMiddleware(redis));

  app.get("/health", async (_req, res) => {
    const databaseOk = await prisma
      .$queryRaw`SELECT 1`
      .then(() => true)
      .catch(() => false);
    const rateStoreOk = await redis.ping();

    res.json({
      ok: databaseOk,
      service: "blockchain-mfa-api",
      dependencies: {
        database: databaseOk ? "online" : "offline",
        rateStore: redis.mode,
        redis: redis.mode === "redis" ? (rateStoreOk ? "online" : "offline") : "not_configured"
      }
    });
  });

  registerAuthRoutes(router, auth, audit);
  app.use(router);

  app.use(errorMiddleware);

  return app;
};
