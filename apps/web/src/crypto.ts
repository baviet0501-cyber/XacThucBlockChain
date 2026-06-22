/**
 * Browser-compatible crypto utilities.
 * Uses the Web Crypto API (subtle) for real SHA-256.
 * NOTE: all hashing here is async — callers must await.
 */

import { keccak256, toBytes } from "viem";

export async function sha256Hex(data: string): Promise<string> {
  const encoder = new TextEncoder();
  const hashBuffer = await crypto.subtle.digest("SHA-256", encoder.encode(data));
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Concatenate two 32-byte hex hashes (WITHOUT 0x prefix) into a 64-byte buffer
 * and hash with keccak256 — matching the on-chain Merkle verifier
 * `MerkleRootRegistry.sol`'s `keccak256(abi.encodePacked(bytes32, bytes32))`.
 * Returns lowercase hex WITHOUT 0x prefix (consistent with sha256Hex above).
 */
export function keccak256ConcatHex(a: string, b: string): string {
  const aBytes = toBytes("0x" + a);
  const bBytes = toBytes("0x" + b);
  const combined = new Uint8Array(aBytes.length + bBytes.length);
  combined.set(aBytes, 0);
  combined.set(bBytes, aBytes.length);
  return keccak256(combined).slice(2);
}
