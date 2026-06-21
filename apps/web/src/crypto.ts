/**
 * Browser-compatible crypto utilities.
 * Uses the Web Crypto API (subtle) for real SHA-256.
 * NOTE: all hashing here is async — callers must await.
 */

export async function sha256Hex(data: string): Promise<string> {
  const encoder = new TextEncoder();
  const hashBuffer = await crypto.subtle.digest("SHA-256", encoder.encode(data));
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}
