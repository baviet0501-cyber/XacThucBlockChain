import bcrypt from "bcryptjs";
import jwt, { SignOptions } from "jsonwebtoken";
import { authenticator } from "otplib";
import crypto from "node:crypto";
import { config } from "./config.js";
import {
  TOTP_DIGITS,
  TOTP_STEP,
  RECOVERY_CODES_COUNT,
} from "@blockchain-mfa/shared";

// ─── Password ───────────────────────────────────────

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
}

export function encryptSecret(
  plaintext: string,
  key: string
): EncryptedData {
  const keyBuffer = crypto.scryptSync(key, "salt", 32);
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv("aes-256-gcm", keyBuffer, iv);
  let ciphertext = cipher.update(plaintext, "utf8", "hex");
  ciphertext += cipher.final("hex");
  const tag = cipher.getAuthTag().toString("hex");
  return { ciphertext, iv: iv.toString("hex"), tag };
}

/** Deterministic encryption with a fixed IV — used only for seeding demo data
    so the same TOTP secret always produces the same ciphertext. */
export function encryptSecretDeterministic(
  plaintext: string,
  key: string
): EncryptedData {
  const keyBuffer = crypto.scryptSync(key, "salt", 32);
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
  const keyBuffer = crypto.scryptSync(key, "salt", 32);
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
  return jwt.sign({ ...payload }, config.jwtSecret, options);
}

export function verifyToken(token: string): JwtPayload {
  return jwt.verify(token, config.jwtSecret) as JwtPayload;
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

export function createRecoveryCodeHash(
  code: string,
  key: string
): string {
  return sha256Hex(code + key);
}
