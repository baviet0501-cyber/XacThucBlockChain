import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import { z } from "zod";

const apiRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

dotenv.config({ path: path.join(apiRoot, ".env") });

const keyPair = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: {
    type: "spki",
    format: "pem"
  },
  privateKeyEncoding: {
    type: "pkcs8",
    format: "pem"
  }
});

const normalizePem = (value: string | undefined) => value?.replace(/\\n/g, "\n").trim();

const optionalString = z.preprocess(
  (value) => (typeof value === "string" && value.trim() === "" ? undefined : value),
  z.string().optional()
);

const envSchema = z.object({
  PORT: z.coerce.number().int().positive().default(4000),
  WEB_ORIGIN: z.string().default("http://localhost:5173"),
  ISSUER_NAME: z.string().default("Blockchain MFA Demo"),
  DATABASE_URL: z
    .string()
    .default("postgresql://mfa:mfa_dev_password@localhost:5432/blockchain_mfa?schema=public"),
  REDIS_URL: optionalString,
  JWT_PRIVATE_KEY: z.string().optional(),
  JWT_PUBLIC_KEY: z.string().optional(),
  APP_ENCRYPTION_KEY: z.string().min(16).default("dev-only-change-me-32-byte-secret!"),
  RPC_URL: z.string().optional(),
  PRIVATE_KEY: z.string().optional(),
  AUDIT_CONTRACT_ADDRESS: z.string().optional()
});

const env = envSchema.parse(process.env);
process.env.DATABASE_URL ??= env.DATABASE_URL;
if (env.REDIS_URL) {
  process.env.REDIS_URL ??= env.REDIS_URL;
}
const jwtPrivateKey = normalizePem(env.JWT_PRIVATE_KEY) ?? keyPair.privateKey;
const jwtPublicKey = normalizePem(env.JWT_PUBLIC_KEY) ?? keyPair.publicKey;

export const config = {
  port: env.PORT,
  webOrigin: env.WEB_ORIGIN,
  issuerName: env.ISSUER_NAME,
  databaseUrl: env.DATABASE_URL,
  redisUrl: env.REDIS_URL,
  jwtPrivateKey,
  jwtPublicKey,
  appEncryptionKey: env.APP_ENCRYPTION_KEY,
  rpcUrl: env.RPC_URL,
  privateKey: env.PRIVATE_KEY,
  auditContractAddress: env.AUDIT_CONTRACT_ADDRESS
};
