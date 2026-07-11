import { BN254_FIELD_MODULUS } from "../wallet/zkSecret";

const encoder = new TextEncoder();

function bytesToBigInt(bytes: Uint8Array): bigint {
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  return value;
}

/** Derive the private field element locally; the passphrase never leaves this browser. */
export async function deriveZkPassSecret(uid: string, passphrase: string): Promise<string> {
  if (!passphrase) throw new Error("ZKPass passphrase is required");
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: encoder.encode(`blockmfa:zkpass:${uid.trim().toLowerCase()}`),
      iterations: 210_000,
    },
    material,
    256
  );
  return ((bytesToBigInt(new Uint8Array(bits)) % (BN254_FIELD_MODULUS - 1n)) + 1n).toString();
}
