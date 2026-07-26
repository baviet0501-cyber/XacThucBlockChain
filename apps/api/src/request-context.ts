import { sha256Hex } from "./security.js";

/**
 * Anything Express-shaped enough to carry a client IP and headers. Kept
 * structural rather than typed as `Request` so route helpers that accept a
 * narrowed request object can reuse it.
 */
export interface RequestLike {
  ip?: string;
  get(name: string): string | undefined;
}

/**
 * Substituted whenever Express cannot determine the value. The exact string is
 * arbitrary; what matters is that every producer and every comparer agree on
 * it. Two modules picking different placeholders is not a cosmetic difference
 * — a challenge written with one and verified against the other can never be
 * completed, and the request fails with an error that blames the wallet.
 */
const UNKNOWN = "unknown";

/**
 * Falsy rather than nullish: a proxy that forwards an empty `User-Agent`
 * header, or an Express deployment that reports an empty `ip`, should land on
 * the same placeholder as a missing one instead of hashing the empty string.
 */
export function clientIp(req: RequestLike): string {
  return req.ip || UNKNOWN;
}

export function clientUserAgent(req: RequestLike): string {
  return req.get("user-agent") || UNKNOWN;
}

/**
 * The context pair stored alongside a challenge or minted into a wallet proof,
 * and recomputed to check it later. Callers must use this on both sides.
 */
export function requestContextHashes(req: RequestLike): {
  ipHash: string;
  userAgentHash: string;
} {
  return {
    ipHash: sha256Hex(clientIp(req)),
    userAgentHash: sha256Hex(clientUserAgent(req)),
  };
}
