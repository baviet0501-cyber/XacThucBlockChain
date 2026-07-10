import { Router, type Request } from "express";
import { getAddress, verifyMessage } from "viem";
import { z } from "zod";
import { AppError } from "@blockchain-mfa/shared";
import { config } from "../config.js";
import { prisma } from "../db/prisma.js";
import { wrap } from "../middleware/async.js";
import { randomId, randomToken, sha256Hex, verifyAccessToken } from "../security.js";
import { getStore } from "../store.js";
import {
  mintWalletProof,
  verifyWalletProof,
  walletProofStoreKey,
  walletRecoveryStoreKey,
  verifyRecoveryToken,
  verifyWalletEnrollmentToken,
  walletEnrollmentStoreKey,
  type WalletChallengePurpose,
} from "../wallet-tokens.js";

const CHALLENGE_TTL_MS = 5 * 60_000;
const CHALLENGE_KEY_PREFIX = "wallet:challenge:";

const createSchema = z.object({
  address: z.string(),
  purpose: z.enum(["bind", "login", "rebind"]),
  mfaChallengeId: z.string().uuid().optional(),
  recoveryToken: z.string().optional(),
});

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
  return {
    ipHash: sha256Hex(req.ip ?? ""),
    userAgentHash: sha256Hex(req.get("user-agent") ?? ""),
  };
}

function walletDomain(): string {
  return new URL(config.webOrigin).host;
}

function buildSiweMessage(input: Pick<StoredWalletChallenge, "siweAddress" | "purpose" | "nonce" | "issuedAt" | "expiresAt">): string {
  return [
    `${walletDomain()} wants you to sign in with your Ethereum account:`,
    input.siweAddress,
    "",
    `Authorize wallet ${input.purpose} for Blockchain MFA.`,
    "",
    `URI: ${config.webOrigin}`,
    "Version: 1",
    "Chain ID: 300",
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
        factorsUsed: 2,
        factorsRequired: 2,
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
  purpose: WalletChallengePurpose,
  mfaChallengeId?: string,
  recoveryToken?: string
): Promise<string> {
  if (purpose === "bind") {
    if (recoveryToken) {
      try {
        try {
          const enrollment = verifyWalletEnrollmentToken(recoveryToken);
          if (!await getStore().get(walletEnrollmentStoreKey(enrollment.jti))) throw new Error("enrollment expired");
          return enrollment.userId;
        } catch {
          const recovery = verifyRecoveryToken(recoveryToken);
          if (!await getStore().get(walletRecoveryStoreKey(recovery.jti, "setup"))) throw new Error("setup expired");
          return recovery.userId;
        }
      } catch {
        throw new AppError("AUTH_001", 401, "Invalid wallet setup token");
      }
    }
    return accessSessionUser(req);
  }
  if (purpose === "rebind") {
    if (!recoveryToken) throw new AppError("AUTH_001", 401, "Wallet recovery token required");
    try {
      const recovery = verifyRecoveryToken(recoveryToken);
      if (!await getStore().get(walletRecoveryStoreKey(recovery.jti, "rebind"))) throw new Error("recovery expired");
      return recovery.userId;
    } catch {
      throw new AppError("AUTH_001", 401, "Invalid wallet recovery token");
    }
  }

  const binding = await prisma.walletBinding.findUnique({ where: { address } });
  if (!binding || binding.status !== "active") {
    throw new AppError("AUTH_001", 401, "Active wallet binding not found");
  }
  if (mfaChallengeId) {
    const challenge = await prisma.mfaChallenge.findUnique({ where: { id: mfaChallengeId } });
    const context = requestContext(req);
    if (
      !challenge ||
      challenge.userId !== binding.userId ||
      challenge.status !== "pending" ||
      challenge.expiresAt <= new Date() ||
      challenge.ipHash !== context.ipHash ||
      challenge.userAgentHash !== context.userAgentHash
    ) {
      throw new AppError("AUTH_004", 403, "MFA challenge context mismatch");
    }
  }
  return binding.userId;
}

export function registerWalletChallengeRoutes(router: Router): Router {
  router.post("/wallet/challenges", wrap(async (req, res) => {
    const input = createSchema.parse(req.body);
    if (config.chainId !== 300) {
      throw new AppError("AUTH_004", 503, "Wallet authentication requires chain 300");
    }
    const siweAddress = checksumAddress(input.address);
    const address = siweAddress.toLowerCase();
    const userId = await resolveChallengeUser(
      req,
      address,
      input.purpose,
      input.mfaChallengeId,
      input.recoveryToken
    );
    const now = new Date();
    const challenge: StoredWalletChallenge = {
      challengeId: randomId(),
      userId,
      address,
      siweAddress,
      purpose: input.purpose,
      mfaChallengeId: input.mfaChallengeId,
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
      mfaChallengeId: challenge.mfaChallengeId,
      ipHash: challenge.ipHash,
      userAgentHash: challenge.userAgentHash,
    });
    const proofPayload = verifyWalletProof(walletProofToken, challenge.purpose);
    await getStore().set(walletProofStoreKey(proofPayload.jti), "1", 5 * 60_000);
    res.json({ walletProofToken, purpose: challenge.purpose, address });
  }));

  return router;
}
