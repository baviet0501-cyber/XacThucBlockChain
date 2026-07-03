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

function optionalEnum<const T extends readonly string[]>(
  key: string,
  allowed: T,
  fallback: T[number]
): T[number] {
  const value = process.env[key];
  if (!value) return fallback;
  if ((allowed as readonly string[]).includes(value)) return value as T[number];
  throw new Error(`Invalid value for ${key}: ${value}`);
}

const blockchainMode = optionalEnum(
  "BLOCKCHAIN_MODE",
  ["simulated", "strict"] as const,
  "simulated"
);

const zkpassProofMode = optionalEnum(
  "ZKPASS_PROOF_MODE",
  ["stub", "real"] as const,
  "stub"
);

const hasChainConfig = Boolean(
  process.env.RPC_URL &&
    process.env.PRIVATE_KEY &&
    process.env.AUDIT_CONTRACT_ADDRESS &&
    process.env.MERKLE_ROOT_REGISTRY_ADDRESS &&
    process.env.COMMITMENT_REGISTRY_ADDRESS
);

if (blockchainMode === "strict" && !hasChainConfig) {
  throw new Error(
    "BLOCKCHAIN_MODE=strict requires RPC_URL, PRIVATE_KEY, AUDIT_CONTRACT_ADDRESS, MERKLE_ROOT_REGISTRY_ADDRESS, and COMMITMENT_REGISTRY_ADDRESS"
  );
}

export const config = {
  port: optionalInt("PORT", 4000),
  webOrigin: optional("WEB_ORIGIN", "http://localhost:5173"),
  issuerName: optional("ISSUER_NAME", "Blockchain MFA Demo"),

  databaseUrl: required("DATABASE_URL"),
  appEncryptionKey: required("APP_ENCRYPTION_KEY"),

  redisUrl: process.env.REDIS_URL,

  jwtSecret: required("JWT_SECRET"),
  refreshJwtSecret: optional("REFRESH_JWT_SECRET", process.env.JWT_SECRET || required("JWT_SECRET")),
  jwtExpiresIn: optional("JWT_EXPIRES_IN", "15m"),
  refreshExpiresIn: optional("REFRESH_EXPIRES_IN", "30d"),

  rpcUrl: process.env.RPC_URL,
  privateKey: process.env.PRIVATE_KEY,
  auditContractAddress: process.env.AUDIT_CONTRACT_ADDRESS,
  merkleRootRegistryAddress: process.env.MERKLE_ROOT_REGISTRY_ADDRESS,
  commitmentRegistryAddress: process.env.COMMITMENT_REGISTRY_ADDRESS,
  chainId: optionalInt("CHAIN_ID", 300),
  auditReconcileIntervalMs: optionalInt("AUDIT_RECONCILE_INTERVAL_MS", 60_000),
  blockchainMode,
  zkpassProofMode,
  hasChainConfig,

  nodeEnv: optional("NODE_ENV", "development"),
  get isDev() {
    return this.nodeEnv === "development";
  },
  get isStrictBlockchainMode() {
    return this.blockchainMode === "strict";
  },
  get isRealZkPassProofMode() {
    return this.zkpassProofMode === "real";
  },
  get allowDevStubs() {
    return this.isDev && !this.isRealZkPassProofMode;
  },
} as const;
