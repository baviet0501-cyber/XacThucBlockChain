import bcrypt from "bcryptjs";
import jwt, { SignOptions } from "jsonwebtoken";
import { authenticator } from "otplib";
import crypto from "node:crypto";
import { z } from "zod";
import { config } from "./config.js";
import {
  TOTP_DIGITS,
  TOTP_STEP,
  RECOVERY_CODES_COUNT,
} from "@blockchain-mfa/shared";

// ─── Password ───────────────────────────────────────

export const passwordSchema = z
  .string()
  .min(8, "Password must be at least 8 characters")
  .max(128, "Password must be at most 128 characters")
  .regex(/[A-Z]/, "Password must contain an uppercase letter")
  .regex(/[a-z]/, "Password must contain a lowercase letter")
  .regex(/[0-9]/, "Password must contain a number");

export async function hashPassword(password: string): Promise<string> {
  return bcrypt.hash(password, 12);
}

export async function verifyPassword(
  password: string,
  hash: string
): Promise<boolean> {
  return bcrypt.compare(password, hash);
}

// ─── TOTP ───────────────────────────────────────────

authenticator.options = {
  digits: TOTP_DIGITS,
  step: TOTP_STEP,
  window: 1,
};

export function createTotpSecret(): string {
  return authenticator.generateSecret();
}

export function generateTotpToken(secret: string): string {
  return authenticator.generate(secret);
}

export function verifyTotpToken(token: string, secret: string): boolean {
  return authenticator.verify({ token, secret });
}

export function generateTotpQrUrl(
  secret: string,
  email: string
): string {
  return authenticator.keyuri(email, config.issuerName, secret);
}

// ─── Encryption (AES-256-GCM) ───────────────────────

export interface EncryptedData {
  ciphertext: string;
  iv: string;
  tag: string;
  /**
   * Per-row scrypt salt (hex). New rows always carry a fresh random salt.
   * Legacy rows (encrypted before this field existed) have a null salt and
   * are decrypted with the historical fixed salt "salt" for backward compat.
   */
  salt?: string;
}

/** Fixed salt used by legacy rows and by the deterministic seed variant. */
const LEGACY_FIXED_SALT = "salt";

export function encryptSecret(
  plaintext: string,
  key: string
): EncryptedData {
  // Per-row random salt — so two rows sharing the same key still derive
  // independent AES keys, defeating key-reuse attacks across ciphertexts.
  const salt = crypto.randomBytes(16);
  const keyBuffer = crypto.scryptSync(key, salt, 32);
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuffer, iv);
  let ciphertext = cipher.update(plaintext, "utf8", "hex");
  ciphertext += cipher.final("hex");
  const tag = cipher.getAuthTag().toString("hex");
  return { ciphertext, iv: iv.toString("hex"), tag, salt: salt.toString("hex") };
}

/** Deterministic encryption with a fixed IV — used only for seeding demo data
    so the same TOTP secret always produces the same ciphertext. */
export function encryptSecretDeterministic(
  plaintext: string,
  key: string
): EncryptedData {
  const keyBuffer = crypto.scryptSync(key, LEGACY_FIXED_SALT, 32);
  // Fixed 16-byte IV — NOT secure for production, but deterministic for seeds
  const iv = Buffer.alloc(16, 0x44);
  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuffer, iv);
  let ciphertext = cipher.update(plaintext, "utf8", "hex");
  ciphertext += cipher.final("hex");
  const tag = cipher.getAuthTag().toString("hex");
  return { ciphertext, iv: iv.toString("hex"), tag };
}

export function decryptSecret(
  data: EncryptedData,
  key: string
): string {
  // Backward compat: rows without `salt` were encrypted with the legacy
  // fixed salt. New rows carry their own random salt.
  const saltBuffer = data.salt ? Buffer.from(data.salt, "hex") : LEGACY_FIXED_SALT;
  const keyBuffer = crypto.scryptSync(key, saltBuffer, 32);
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    keyBuffer,
    Buffer.from(data.iv, "hex")
  );
  decipher.setAuthTag(Buffer.from(data.tag, "hex"));
  let plaintext = decipher.update(data.ciphertext, "hex", "utf8");
  plaintext += decipher.final("utf8");
  return plaintext;
}

// ─── JWT ────────────────────────────────────────────

export interface JwtPayload {
  userId: string;
  email: string;
  roles: string[];
  sessionId: string;
}

export function signAccessToken(payload: JwtPayload): string {
  const options = {
    expiresIn: config.jwtExpiresIn,
  } as SignOptions;
  return jwt.sign({ ...payload }, config.jwtSecret, options);
}

export function signRefreshToken(payload: JwtPayload): string {
  const options = {
    expiresIn: config.refreshExpiresIn,
  } as SignOptions;
  // No fallback to jwtSecret: config always derives a distinct refresh key, and
  // silently signing with the access key would undo that separation.
  return jwt.sign({ ...payload }, config.refreshJwtSecret, options);
}

export function verifyAccessToken(token: string): JwtPayload {
  return jwt.verify(token, config.jwtSecret) as JwtPayload;
}

export function verifyRefreshToken(token: string): JwtPayload {
  return jwt.verify(token, config.refreshJwtSecret) as JwtPayload;
}

export function verifyToken(token: string): JwtPayload {
  return verifyAccessToken(token);
}

// ─── Random Helpers ─────────────────────────────────

export function randomToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("hex");
}

export function randomId(): string {
  return crypto.randomUUID();
}

export function sha256Hex(data: string): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

// ─── Recovery Codes ─────────────────────────────────

export function createRecoveryCodes(): string[] {
  const codes: string[] = [];
  for (let i = 0; i < RECOVERY_CODES_COUNT; i++) {
    const code = crypto.randomBytes(4).toString("hex").toUpperCase();
    codes.push(code);
  }
  return codes;
}

/**
 * Hash a recovery code with bcrypt (cost 12). The salt is embedded in the
 * returned hash string, so no separate salt column is needed.
 *
 * Recovery codes only carry 32 bits of entropy (4 random bytes), which is too
 * weak for a fast hash like SHA-256 — an attacker with the DB could brute-force
 * all ~4 billion values quickly on a GPU. bcrypt's slow KDF makes exhaustive
 * brute-force prohibitively expensive while keeping verification cheap enough
 * for the rare recovery flow.
 */
export async function createRecoveryCodeHash(code: string): Promise<string> {
  return bcrypt.hash(code, 12);
}

/** Verify a recovery code against its bcrypt hash. */
export async function verifyRecoveryCode(
  code: string,
  hash: string
): Promise<boolean> {
  return bcrypt.compare(code, hash);
}
