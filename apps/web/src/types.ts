export type View = "enroll" | "login" | "security" | "audits" | "zkpass";

export type PublicUser = {
  id: string;
  email: string;
  displayName: string;
  roles: string[];
  mfaEnabled: boolean;
  createdAt: string;
  lastLoginAt?: string;
};

export type RegisterResponse = {
  user: PublicUser;
  factorId: string;
  otpAuthUrl: string;
  manualSecret: string;
  qrCodeDataUrl: string;
};

export type ConfirmResponse = {
  user: PublicUser;
  recoveryCodes: string[];
};

export type LoginResponse = {
  challengeId: string;
  expiresAt: string;
  user: PublicUser;
};

export type Audit = {
  id: string;
  userId?: string;
  eventType: string;
  eventHash: string;
  txHash: string;
  outcome: "success" | "failure";
  reason?: string;
  occurredAt: string;
  chainMode: "evm" | "simulated" | "failed";
  anchorStatus: "queued" | "anchored" | "simulated" | "failed";
  blockNumber?: number;
};

export type TokenPair = {
  accessToken: string;
  refreshToken: string;
  tokenType: "Bearer";
  expiresIn: number;
  refreshExpiresAt: string;
};

export type VerifyResponse = TokenPair & {
  user: PublicUser;
  audit: Audit;
};

export type RefreshResponse = TokenPair & {
  user: PublicUser;
};

export type OverviewResponse = {
  user: PublicUser;
  factors: Array<{
    id: string;
    type: string;
    status: string;
    confirmedAt?: string;
    revokedAt?: string;
    createdAt: string;
  }>;
  activeSessions: number;
  latestEvents: Audit[];
};

export type SessionState = TokenPair & {
  user: PublicUser;
  audit?: Audit;
};

export type ZkPassState = {
  identitySecret: string;
  identityCommitment: string;
};
