import type { Request } from "express";
import { AppError } from "@blockchain-mfa/shared";
import { config } from "../config.js";
import { prisma } from "../db/prisma.js";
import { sha256Hex } from "../security.js";
import { getStore } from "../store.js";
import { verifyWalletProof, walletProofStoreKey } from "../wallet-tokens.js";

/**
 * Validate a login wallet proof WITHOUT spending it. Callers that can still
 * refuse the request for a deterministic reason — a factor state no signature
 * could ever satisfy — should verify first and burn only once they are
 * committed, otherwise every retry costs the user another MetaMask signature.
 */
export async function verifyLoginWalletProof(args: {
  token: string;
  challengeId: string;
  userId: string;
  walletBindingId: string | null;
  req: Request;
}): Promise<{ jti: string }> {
  let proof;
  try {
    proof = verifyWalletProof(args.token, "login");
  } catch {
    throw new AppError("AUTH_001", 401, "Valid login wallet proof required");
  }
  const ipHash = sha256Hex(args.req.ip ?? "unknown");
  const userAgentHash = sha256Hex(args.req.get("user-agent") ?? "unknown");
  if (
    proof.userId !== args.userId || proof.mfaChallengeId !== args.challengeId ||
    proof.ipHash !== ipHash || proof.userAgentHash !== userAgentHash
  ) {
    throw new AppError("AUTH_004", 403, "Wallet login proof context mismatch");
  }
  if (!args.walletBindingId) {
    throw new AppError("FACTOR_003", 403, "Selected factor is not wallet-bound");
  }
  const binding = await prisma.walletBinding.findUnique({ where: { id: args.walletBindingId } });
  if (
    !binding || binding.userId !== args.userId || binding.status !== "active" ||
    binding.address !== proof.address || binding.chainId !== config.chainId
  ) {
    throw new AppError("AUTH_004", 409, "The connected MetaMask account is not the wallet this factor is bound to — switch accounts in MetaMask and try again");
  }
  return { jti: proof.jti };
}

/** Spend a previously verified single-use wallet proof. */
export async function burnLoginWalletProof(jti: string): Promise<void> {
  if (!await getStore().take(walletProofStoreKey(jti))) {
    throw new AppError("AUTH_001", 401, "Wallet login proof expired or consumed");
  }
}

export async function consumeLoginWalletProof(args: {
  token: string;
  challengeId: string;
  userId: string;
  walletBindingId: string | null;
  req: Request;
}): Promise<void> {
  const { jti } = await verifyLoginWalletProof(args);
  await burnLoginWalletProof(jti);
}
