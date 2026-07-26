import { Router, type Request } from "express";
import { getAddress, verifyMessage } from "viem";
import { z } from "zod";
import { AppError } from "@blockchain-mfa/shared";
import { config } from "../config.js";
import { prisma } from "../db/prisma.js";
import { wrap } from "../middleware/async.js";
import { requestContextHashes } from "../request-context.js";
import { randomId, randomToken, sha256Hex, verifyAccessToken } from "../security.js";
import { getStore } from "../store.js";
import {
  mintWalletProof,
  verifyWalletProof,
  walletProofStoreKey,
  type WalletChallengePurpose,
} from "../wallet-tokens.js";

const CHALLENGE_TTL_MS = 5 * 60_000;
const CHALLENGE_KEY_PREFIX = "wallet:challenge:";

const createSchema = z.discriminatedUnion("purpose", [
  z.object({ address: z.string(), purpose: z.enum(["enroll", "revoke", "rotate"]) }).strict(),
  z.object({ address: z.string(), purpose: z.literal("login"), mfaChallengeId: z.string().uuid() }).strict(),
]);

const verifySchema = z.object({
  challengeId: z.string().uuid(),
  address: z.string(),
  signature: z.string().regex(/^0x[0-9a-fA-F]{130}$/),
}).strict();

interface StoredWalletChallenge {
  challengeId: string;
  userId: string;
  address: string;
  siweAddress: string;
  purpose: WalletChallengePurpose;
  mfaChallengeId?: string;
  chainId: number;
  ipHash: string;
  userAgentHash: string;
  nonce: string;
  issuedAt: string;
  expiresAt: string;
  message: string;
}

function normalizeAddress(address: string): string {
  try {
    return getAddress(address).toLowerCase();
  } catch {
    throw new AppError("AUTH_004", 422, "Invalid wallet address");
  }
}

function checksumAddress(address: string): string {
  try {
    return getAddress(address);
  } catch {
    throw new AppError("AUTH_004", 422, "Invalid wallet address");
  }
}

function requestContext(req: Request): { ipHash: string; userAgentHash: string } {
  // This module used to fall back to the empty string while every other module
  // used "unknown". The hashes it stores are compared in three places outside
  // this file — the pending MFA challenge row written by login, and the
  // enroll/revoke/rotate and login wallet-proof verifiers — so a request
  // missing an IP or a User-Agent header failed all three with a context
  // mismatch it could never resolve.
  return requestContextHashes(req);
}

function walletDomain(): string {
  return new URL(config.webOrigin).host;
}

function buildSiweMessage(input: Pick<StoredWalletChallenge, "siweAddress" | "purpose" | "chainId" | "nonce" | "issuedAt" | "expiresAt">): string {
  return [
    `${walletDomain()} wants you to sign in with your Ethereum account:`,
    input.siweAddress,
    "",
    `Authorize wallet ${input.purpose} for Blockchain MFA.`,
    "",
    `URI: ${config.webOrigin}`,
    "Version: 1",
    `Chain ID: ${input.chainId}`,
    `Nonce: ${input.nonce}`,
    `Issued At: ${input.issuedAt}`,
    `Expiration Time: ${input.expiresAt}`,
    "Resources:",
    `- urn:blockchain-mfa:wallet:${input.purpose}`,
  ].join("\n");
}

async function accessSessionUser(req: Request): Promise<string> {
  const header = req.get("authorization");
  if (!header?.startsWith("Bearer ")) {
    throw new AppError("AUTH_001", 401, "Valid access session required");
  }
  try {
    const payload = verifyAccessToken(header.slice(7));
    const session = await prisma.session.findFirst({
      where: {
        id: payload.sessionId,
        userId: payload.userId,
        revokedAt: null,
        expiresAt: { gt: new Date() },
      },
    });
    if (!session) throw new Error("session unavailable");
    return payload.userId;
  } catch {
    throw new AppError("AUTH_001", 401, "Valid access session required");
  }
}

async function resolveChallengeUser(
  req: Request,
  address: string,
  input: z.infer<typeof createSchema>
): Promise<{ userId: string; mfaChallengeId?: string }> {
  if (input.purpose === "login") {
    const challenge = await prisma.mfaChallenge.findUnique({ where: { id: input.mfaChallengeId } });
    const context = requestContext(req);
    if (
      !challenge || challenge.status !== "pending" || challenge.expiresAt <= new Date() ||
      challenge.ipHash !== context.ipHash || challenge.userAgentHash !== context.userAgentHash
    ) {
      throw new AppError("AUTH_004", 403, "Pending MFA challenge context mismatch");
    }
    const binding = await prisma.walletBinding.findUnique({ where: { userId: challenge.userId } });
    if (
      !binding || binding.status !== "active" || binding.address !== address ||
      binding.chainId !== config.chainId
    ) {
      throw new AppError("AUTH_004", 409, "Active wallet binding does not match this login");
    }
    return { userId: challenge.userId, mfaChallengeId: challenge.id };
  }

  const userId = await accessSessionUser(req);
  const [binding, addressBinding] = await Promise.all([
    prisma.walletBinding.findUnique({ where: { userId } }),
    prisma.walletBinding.findUnique({ where: { address } }),
  ]);
  if (addressBinding && addressBinding.userId !== userId) {
    throw new AppError("AUTH_004", 409, "Wallet is already bound to another account");
  }
  if (binding && binding.address !== address) {
    throw new AppError("AUTH_004", 409, "Wallet address must match the existing binding");
  }
  if (input.purpose !== "enroll" && (!binding || binding.status !== "active")) {
    throw new AppError("AUTH_004", 409, "Active wallet binding not found");
  }
  return { userId };
}

export function registerWalletChallengeRoutes(router: Router): Router {
  router.post("/wallet/challenges", wrap(async (req, res) => {
    const input = createSchema.parse(req.body);
    const siweAddress = checksumAddress(input.address);
    const address = siweAddress.toLowerCase();
    const resolved = await resolveChallengeUser(req, address, input);
    const now = new Date();
    const challenge: StoredWalletChallenge = {
      challengeId: randomId(),
      userId: resolved.userId,
      address,
      siweAddress,
      purpose: input.purpose,
      ...(resolved.mfaChallengeId ? { mfaChallengeId: resolved.mfaChallengeId } : {}),
      chainId: config.chainId,
      ...requestContext(req),
      nonce: randomToken(8),
      issuedAt: now.toISOString(),
      expiresAt: new Date(now.getTime() + CHALLENGE_TTL_MS).toISOString(),
      message: "",
    };
    challenge.message = buildSiweMessage(challenge);
    await getStore().set(
      `${CHALLENGE_KEY_PREFIX}${challenge.challengeId}`,
      JSON.stringify(challenge),
      CHALLENGE_TTL_MS
    );
    res.status(201).json({
      challengeId: challenge.challengeId,
      address,
      purpose: challenge.purpose,
      chainId: challenge.chainId,
      message: challenge.message,
      expiresAt: challenge.expiresAt,
    });
  }));

  router.post("/wallet/challenges/verify", wrap(async (req, res) => {
    const input = verifySchema.parse(req.body);
    const raw = await getStore().take(`${CHALLENGE_KEY_PREFIX}${input.challengeId}`);
    if (!raw) throw new AppError("AUTH_007", 410, "Wallet challenge expired or consumed");

    const challenge = JSON.parse(raw) as StoredWalletChallenge;
    const address = normalizeAddress(input.address);
    const context = requestContext(req);
    if (
      challenge.challengeId !== input.challengeId ||
      challenge.address !== address ||
      challenge.ipHash !== context.ipHash ||
      challenge.userAgentHash !== context.userAgentHash
    ) {
      throw new AppError("AUTH_004", 403, "Wallet challenge context mismatch");
    }
    if (new Date(challenge.expiresAt) <= new Date()) {
      throw new AppError("AUTH_007", 410, "Wallet challenge expired");
    }
    if (challenge.message !== buildSiweMessage(challenge)) {
      throw new AppError("AUTH_004", 403, "Wallet challenge message context mismatch");
    }
    let valid = false;
    try {
      valid = await verifyMessage({
        address: address as `0x${string}`,
        message: challenge.message,
        signature: input.signature as `0x${string}`,
      });
    } catch {
      valid = false;
    }
    if (!valid) throw new AppError("AUTH_001", 401, "Invalid wallet signature");

    const walletProofToken = mintWalletProof({
      purpose: challenge.purpose,
      userId: challenge.userId,
      address,
      challengeId: challenge.challengeId,
      ipHash: challenge.ipHash,
      userAgentHash: challenge.userAgentHash,
      ...(challenge.mfaChallengeId ? { mfaChallengeId: challenge.mfaChallengeId } : {}),
    });
    const proofPayload = verifyWalletProof(walletProofToken, challenge.purpose);
    await getStore().set(walletProofStoreKey(proofPayload.jti), "1", 5 * 60_000);
    res.json({
      walletProofToken,
      purpose: challenge.purpose,
      address,
      ...(challenge.mfaChallengeId ? { mfaChallengeId: challenge.mfaChallengeId } : {}),
    });
  }));

  return router;
}
