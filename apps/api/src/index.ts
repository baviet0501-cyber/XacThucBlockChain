import { BlockchainAuditService } from "./blockchain.js";
import { createApp } from "./app.js";
import { config } from "./config.js";
import { createRedisClient, MemoryRateStore, RedisRateStore } from "./db/redis.js";
import { prisma } from "./db/prisma.js";

const redisClient = config.redisUrl ? createRedisClient(config.redisUrl) : undefined;
const redis = redisClient ? new RedisRateStore(redisClient) : new MemoryRateStore();
const blockchain = new BlockchainAuditService({
  rpcUrl: config.rpcUrl,
  privateKey: config.privateKey,
  contractAddress: config.auditContractAddress
});

const app = createApp({
  prisma,
  redis,
  blockchain,
  config
});

app.listen(config.port, () => {
  console.log(`Blockchain MFA API listening on http://localhost:${config.port}`);
});

const shutdown = async () => {
  await prisma.$disconnect();
  redisClient?.disconnect();
};

process.on("SIGINT", () => {
  shutdown().finally(() => process.exit(0));
});

process.on("SIGTERM", () => {
  shutdown().finally(() => process.exit(0));
});
