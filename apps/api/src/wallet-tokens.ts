import jwt, { type SignOptions } from "jsonwebtoken";
import { config } from "./config.js";
import { randomId } from "./security.js";

export type WalletChallengePurpose = "bind" | "login" | "rebind";

export interface RecoveryTokenPayload {
  scope: "wallet:rebind";
  userId: string;
  jti: string;
}

export interface WalletProofPayload {
  scope: "wallet:proof";
  purpose: WalletChallengePurpose;
  userId: string;
  address: string;
  challengeId: string;
  mfaChallengeId?: string;
  ipHash: string;
  userAgentHash: string;
  jti: string;
}

export function walletProofStoreKey(jti: string): string {
  return `wallet:proof:${jti}`;
}

export function walletRecoveryStoreKey(jti: string, phase: "rebind" | "setup"): string {
  return `wallet:recovery:${phase}:${jti}`;
}

const tokenOptions = (expiresIn: string): SignOptions => ({
  algorithm: "HS256",
  expiresIn: expiresIn as SignOptions["expiresIn"],
});

export function mintRecoveryToken(input: { userId: string }): string {
  return jwt.sign(
    { scope: "wallet:rebind", userId: input.userId, jti: randomId() },
    config.jwtSecret,
    tokenOptions("10m")
  );
}

export function verifyRecoveryToken(token: string): RecoveryTokenPayload {
  const payload = jwt.verify(token, config.jwtSecret, { algorithms: ["HS256"] }) as Partial<RecoveryTokenPayload>;
  if (payload.scope !== "wallet:rebind" || !payload.userId || !payload.jti) {
    throw new Error("Invalid wallet recovery token scope");
  }
  return payload as RecoveryTokenPayload;
}

type WalletProofInput = Omit<WalletProofPayload, "scope" | "jti" | "ipHash" | "userAgentHash"> &
  Partial<Pick<WalletProofPayload, "ipHash" | "userAgentHash">>;

export function mintWalletProof(input: WalletProofInput): string {
  return jwt.sign(
    { scope: "wallet:proof", ...input, jti: randomId() },
    config.jwtSecret,
    tokenOptions("5m")
  );
}

export function verifyWalletProof(
  token: string,
  requestedPurpose: WalletChallengePurpose
): WalletProofPayload {
  const payload = jwt.verify(token, config.jwtSecret, { algorithms: ["HS256"] }) as Partial<WalletProofPayload>;
  if (
    payload.scope !== "wallet:proof" ||
    payload.purpose !== requestedPurpose ||
    !payload.userId ||
    !payload.address ||
    !payload.challengeId ||
    !payload.ipHash ||
    !payload.userAgentHash ||
    !payload.jti
  ) {
    throw new Error("Invalid wallet proof scope or purpose");
  }
  return payload as WalletProofPayload;
}
