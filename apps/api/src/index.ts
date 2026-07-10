import { config } from "./config.js";
import { createApp } from "./app.js";
import { checkDatabaseConnection } from "./db/prisma.js";
import { startAuditReconcileWorker } from "./modules/audit-worker.js";

async function main() {
  // Check database connection
  const dbConnected = await checkDatabaseConnection();
  if (!dbConnected) {
    console.warn("⚠️  Database connection failed. Starting in degraded mode.");
  } else {
    console.log("✅ Database connected");
  }

  const app = createApp();
  const stopAuditWorker = startAuditReconcileWorker();

  const shutdown = () => {
    stopAuditWorker();
    process.exit(0);
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);

  app.listen(config.port, () => {
    console.log(`
🚀 Blockchain MFA API
   Port:      ${config.port}
   Web:       ${config.webOrigin}
   Mode:      ${config.isDev ? "development" : "production"}
   DB:        ${dbConnected ? "connected" : "disconnected"}
   Store:     ${config.redisUrl ? "redis" : "memory"}
   Blockchain: ${config.rpcUrl ? "configured" : "simulated (no RPC)"}
    `);
  });
}

main().catch((err) => {
  console.error("❌ Failed to start server:", err);
  process.exit(1);
});
