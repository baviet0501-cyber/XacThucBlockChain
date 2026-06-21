import { config as dotEnvConfig } from "dotenv";
dotEnvConfig();

function required(key: string): string {
  const val = process.env[key];
  if (!val) throw new Error(`Missing required env var: ${key}`);
  return val;
}

function optional(key: string, fallback: string): string {
  return process.env[key] || fallback;
}

function optionalInt(key: string, fallback: number): number {
  const v = process.env[key];
  return v ? parseInt(v, 10) : fallback;
}

export const config = {
  port: optionalInt("PORT", 4000),
  webOrigin: optional("WEB_ORIGIN", "http://localhost:5173"),
  issuerName: optional("ISSUER_NAME", "Blockchain MFA Demo"),

  databaseUrl: required("DATABASE_URL"),
  appEncryptionKey: required("APP_ENCRYPTION_KEY"),

  redisUrl: process.env.REDIS_URL,

  jwtSecret: required("JWT_SECRET"),
  jwtExpiresIn: optional("JWT_EXPIRES_IN", "15m"),
  refreshExpiresIn: optional("REFRESH_EXPIRES_IN", "30d"),

  rpcUrl: process.env.RPC_URL,
  privateKey: process.env.PRIVATE_KEY,
  auditContractAddress: process.env.AUDIT_CONTRACT_ADDRESS,
  merkleRootRegistryAddress: process.env.MERKLE_ROOT_REGISTRY_ADDRESS,
  commitmentRegistryAddress: process.env.COMMITMENT_REGISTRY_ADDRESS,
  chainId: optionalInt("CHAIN_ID", 300),

  nodeEnv: optional("NODE_ENV", "development"),
  get isDev() {
    return this.nodeEnv === "development";
  },
} as const;
