/**
 * zkAuth backend service — challenge creation only.
 *
 * NOTE: server-side enrollment was removed — the client builds the Merkle tree
 * itself (see apps/web/src/zkp/zkauth.ts) because otplib cannot generate TOTP
 * tokens for future timesteps, which produced an inconsistent tree. The Groth16
 * verification path lives in ./zkauth-proof.ts; there is no other server-side
 * Merkle verification.
 */

import { randomToken } from "../security.js";

// ─── Challenge / Nonce ──────────────────────────────

/**
 * Generate a challenge nonce for zkAuth
 * Returns the current timestep and a random nonce
 */
export function createZkAuthChallenge(): { nonce: string; timestep: number } {
  const nonce = BigInt("0x" + randomToken(16)).toString();
  const timestep = Math.floor(Date.now() / 30000);
  return { nonce, timestep };
}
