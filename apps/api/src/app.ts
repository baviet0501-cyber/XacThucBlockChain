import express from "express";
import cors from "cors";
import helmet from "helmet";
import { Router } from "express";
import { config } from "./config.js";
import { requestIdMiddleware } from "./middleware/requestId.js";
import { rateLimitMiddleware } from "./middleware/rateLimit.js";
import { errorMiddleware } from "./middleware/error.js";
import { registerAuthRoutes } from "./modules/auth.js";
import { registerPasswordResetRoutes } from "./modules/password-reset.js";
import { registerFactorRoutes } from "./modules/factor.js";
import { registerAuditRoutes } from "./modules/audit.js";
import { registerBlockchainRoutes } from "./modules/blockchain.js";
import { registerHealthRoutes } from "./modules/health.js";
import { registerZKPassRoutes } from "./modules/zkpass.js";
import { registerZkAuthRoutes } from "./modules/zkauth.js";
import { registerWalletChallengeRoutes } from "./modules/wallet-challenges.js";
import { registerWalletMfaRoutes } from "./modules/wallet-mfa.js";

export function createApp(): express.Application {
  const app = express();

  // ── Middleware ────────────────────────────────────
  app.use(helmet());
  app.use(
    cors({
      origin: (origin, callback) => {
        const allowedOrigins = [
          config.webOrigin,
          ...(config.isDev
            ? ["http://localhost:5173", "http://localhost:3000"]
            : []),
        ];
        // Allow: no-origin requests (curl, server-to-server) or whitelisted origins.
        if (!origin || allowedOrigins.includes(origin)) {
          callback(null, true);
        } else if (config.isDev) {
          // In development only, also allow any other origin but log it loudly so
          // misconfigurations are visible. Never reach this branch in production.
          console.warn(`[cors] dev: allowing unlisted origin ${origin}`);
          callback(null, true);
        } else {
          // Fail closed in production — reject unknown origins to prevent
          // CSRF / credential theft when `credentials: true` is set.
          callback(new Error(`Not allowed by CORS: ${origin}`));
        }
      },
      credentials: true,
    })
  );
  app.use(express.json({ limit: "1mb" }));
  app.use(requestIdMiddleware);
  app.use(rateLimitMiddleware);

  // ── Routes ────────────────────────────────────────
  const v1Router = Router();

  registerHealthRoutes(v1Router);
  registerAuthRoutes(v1Router);
  registerPasswordResetRoutes(v1Router);
  registerFactorRoutes(v1Router);
  registerAuditRoutes(v1Router);
  registerBlockchainRoutes(v1Router);
  registerZKPassRoutes(v1Router);
  registerZkAuthRoutes(v1Router);
  registerWalletChallengeRoutes(v1Router);
  registerWalletMfaRoutes(v1Router);

  app.use("/v1", v1Router);

  // Also support legacy /api routes
  app.use("/api", v1Router);

  // Health at root
  app.get("/health", (req, res, next) => {
    // Forward to health route
    const healthRouter = Router();
    registerHealthRoutes(healthRouter);
    healthRouter(req, res, next);
  });

  // ── Error handling ───────────────────────────────
  app.use(errorMiddleware);

  return app;
}
