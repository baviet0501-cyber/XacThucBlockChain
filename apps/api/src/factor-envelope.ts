import { AppError } from "@blockchain-mfa/shared";

export const MAX_FACTOR_ENVELOPE_BYTES = 2 * 1024 * 1024;
const SCHEME = "x25519-xsalsa20-poly1305" as const;
const BASE64_PATTERN = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export interface StoredFactorEnvelope {
  ciphertext: string;
  scheme: typeof SCHEME;
  version: 1;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function base64Length(value: unknown): number | null {
  if (typeof value !== "string" || !value || !BASE64_PATTERN.test(value)) return null;
  const decoded = Buffer.from(value, "base64");
  return decoded.toString("base64") === value ? decoded.length : null;
}

export function parseEncryptedFactorEnvelope(ciphertext: string): StoredFactorEnvelope {
  if (Buffer.byteLength(ciphertext, "utf8") > MAX_FACTOR_ENVELOPE_BYTES) {
    throw new AppError("AUTH_004", 422, "Encrypted factor envelope is too large");
  }
  try {
    const value = JSON.parse(ciphertext) as unknown;
    if (!isRecord(value)) throw new Error();
    const keys = Object.keys(value).sort().join(",");
    if (
      keys !== "ciphertext,ephemPublicKey,nonce,version" ||
      value.version !== SCHEME ||
      base64Length(value.nonce) !== 24 ||
      base64Length(value.ephemPublicKey) !== 32 ||
      (base64Length(value.ciphertext) ?? 0) < 16
    ) {
      throw new Error();
    }
  } catch {
    throw new AppError("AUTH_004", 422, "Invalid encrypted factor envelope");
  }
  return { ciphertext, scheme: SCHEME, version: 1 };
}
