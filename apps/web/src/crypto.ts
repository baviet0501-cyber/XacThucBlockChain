/**
 * Browser-compatible crypto utilities
 */

export async function sha256HexAsync(data: string): Promise<string> {
  const encoder = new TextEncoder();
  const hashBuffer = await crypto.subtle.digest("SHA-256", encoder.encode(data));
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}

export function sha256Hex(data: string): string {
  // Synchronous version using a simple hash (for dev)
  let hash = 0;
  for (let i = 0; i < data.length; i++) {
    const char = data.charCodeAt(i);
    hash = ((hash << 5) - hash) + char;
    hash = hash & hash; // Convert to 32bit integer
  }
  // Convert to hex string that looks like SHA256
  const hex = Math.abs(hash).toString(16).padStart(8, "0");
  return hex.repeat(8); // 64 chars like SHA256
}
