import jwt, { type SignOptions } from "jsonwebtoken";
import { config } from "./config.js";
import { randomId } from "./security.js";

export type WalletChallengePurpose = "enroll" | "revoke" | "rotate" | "login";

export interface WalletProofPayload {
  scope: "wallet:proof";
  purpose: WalletChallengePurpose;
  userId: string;
  address: string;
  challengeId: string;
  ipHash: string;
  userAgentHash: string;
  mfaChallengeId?: string;
  jti: string;
}

export function walletProofStoreKey(jti: string): string {
  return `wallet:proof:${jti}`;
}

const tokenOptions = (expiresIn: string): SignOptions => ({
  algorithm: "HS256",
  expiresIn: expiresIn as SignOptions["expiresIn"],
});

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
    (requestedPurpose === "login" && !payload.mfaChallengeId) ||
    !payload.jti
  ) {
    throw new Error("Invalid wallet proof scope or purpose");
  }
  return payload as WalletProofPayload;
}
