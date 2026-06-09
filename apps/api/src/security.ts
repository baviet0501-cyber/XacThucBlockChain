import bcrypt from "bcryptjs";
import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import { authenticator } from "otplib";
import type { AuditOutcome } from "./types.js";

authenticator.options = {
  digits: 6,
  step: 30,
  window: 1
};

export type EncryptedSecret = {
  ciphertext: string;
  iv: string;
  tag: string;
};

export type AccessTokenClaims = {
  sub: string;
  email: string;
  roles: string[];
  sessionId: string;
  mfaVerified: boolean;
  iss: "blockchain-mfa";
};

export const normalizeEmail = (email: string) => email.trim().toLowerCase();

export const hashPassword = (password: string) => bcrypt.hash(password, 12);

export const verifyPassword = (password: string, passwordHash: string) => bcrypt.compare(password, passwordHash);

export const createTotpSecret = () => authenticator.generateSecret();

export const createOtpAuthUrl = (email: string, issuer: string, secret: string) =>
  authenticator.keyuri(email, issuer, secret);

export const verifyTotpToken = (token: string, secret: string) => {
  const normalizedToken = token.replace(/\s/g, "");
  return authenticator.verify({ token: normalizedToken, secret });
};

export const sha256Hex = (value: string) => crypto.createHash("sha256").update(value, "utf8").digest("hex");

export const bytes32Hash = (value: string) => `0x${sha256Hex(value)}`;

export const randomId = () => crypto.randomUUID();

export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString("hex");

export const hashRequestMetadata = (value: string | undefined) =>
  bytes32Hash(value && value.length > 0 ? value : "unknown");

export const createRecoveryCodes = (count = 8) =>
  Array.from({ length: count }, () => {
    const left = crypto.randomBytes(3).toString("hex").toUpperCase();
    const right = crypto.randomBytes(3).toString("hex").toUpperCase();
    return `${left}-${right}`;
  });

export const hashRecoveryCode = (code: string) => bytes32Hash(code.trim().toUpperCase());

const deriveKey = (keyMaterial: string) => crypto.createHash("sha256").update(keyMaterial, "utf8").digest();

export const encryptSecret = (secret: string, keyMaterial: string): EncryptedSecret => {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", deriveKey(keyMaterial), iv);
  const ciphertext = Buffer.concat([cipher.update(secret, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    ciphertext: ciphertext.toString("base64"),
    iv: iv.toString("base64"),
    tag: tag.toString("base64")
  };
};

export const decryptSecret = (encrypted: EncryptedSecret, keyMaterial: string) => {
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    deriveKey(keyMaterial),
    Buffer.from(encrypted.iv, "base64")
  );
  decipher.setAuthTag(Buffer.from(encrypted.tag, "base64"));

  return Buffer.concat([
    decipher.update(Buffer.from(encrypted.ciphertext, "base64")),
    decipher.final()
  ]).toString("utf8");
};

export const createRecoveryCodeHash = (code: string, keyMaterial: string) =>
  crypto
    .createHmac("sha256", deriveKey(keyMaterial))
    .update(code.trim().toUpperCase(), "utf8")
    .digest("hex");

export const createRefreshTokenHash = (token: string) => bytes32Hash(`refresh:${token}`);

export const signAccessToken = (
  claims: Omit<AccessTokenClaims, "iss">,
  privateKey: string,
  expiresIn: jwt.SignOptions["expiresIn"] = "15m"
) =>
  jwt.sign({ ...claims, iss: "blockchain-mfa" as const }, privateKey, {
    algorithm: "RS256",
    expiresIn
  });

export const verifyAccessToken = (token: string, publicKey: string): AccessTokenClaims & jwt.JwtPayload =>
  jwt.verify(token, publicKey, {
    algorithms: ["RS256"],
    issuer: "blockchain-mfa"
  }) as AccessTokenClaims & jwt.JwtPayload;

type AuditHashInput = {
  userCommitment: string;
  factorCommitment: string;
  requestCommitment: string;
  outcome: AuditOutcome;
  occurredAt: string;
  ipHash: string;
  userAgentHash: string;
};

export const createAuditEventHash = (input: AuditHashInput) => {
  const canonical = [
    input.userCommitment,
    input.factorCommitment,
    input.requestCommitment,
    input.outcome,
    input.occurredAt,
    input.ipHash,
    input.userAgentHash
  ].join("|");

  return bytes32Hash(canonical);
};
