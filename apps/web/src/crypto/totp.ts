/**
 * RFC 6238 TOTP (Time-based One-Time Password) for the browser.
 * Uses HMAC-SHA1 + dynamic truncation, 6 digits, 30s step — compatible with
 * Google Authenticator / Microsoft Authenticator / otplib (server).
 *
 * Base32 alphabet is RFC 4648 (A-Z2-7), the format authenticator apps use.
 */

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Decode(input: string): Uint8Array {
  const clean = input.replace(/=+$/, "").toUpperCase().replace(/\s/g, "");
  const bits: string[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error(`Invalid base32 character: ${ch}`);
    bits.push(idx.toString(2).padStart(5, "0"));
  }
  const allBits = bits.join("");
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= allBits.length; i += 8) {
    bytes.push(parseInt(allBits.slice(i, i + 8), 2));
  }
  return new Uint8Array(bytes);
}

function intToBytes(num: bigint): Uint8Array {
  // 64-bit big-endian counter
  const buf = new Uint8Array(8);
  let v = num;
  for (let i = 7; i >= 0; i--) {
    buf[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return buf;
}

/**
 * Generate a TOTP for a given timestep.
 * @param secretBase32 - base32 secret (e.g. "JBSWY3DPEHPK3PXP")
 * @param timestep - counter = floor(unixSeconds / step). Pass explicit for tests.
 * @param digits - default 6 (matches authenticator apps)
 * @param step - seconds per step, default 30
 */
export async function generateTotp(
  secretBase32: string,
  timestep: number,
  digits = 6,
  step = 30
): Promise<string> {
  const counter = BigInt(Math.floor(timestep));
  const key = base32Decode(secretBase32);
  const msg = intToBytes(counter);

  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key as BufferSource,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"]
  );
  const hmac = new Uint8Array(
    await crypto.subtle.sign("HMAC", cryptoKey, msg as BufferSource)
  );

  // Dynamic truncation (RFC 4226)
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);

  return (binary % 10 ** digits).toString().padStart(digits, "0");
}

/** Current TOTP timestep (counter = floor(unixSeconds / step)). */
export function currentTimestep(step = 30): number {
  return Math.floor(Date.now() / 1000 / step);
}
