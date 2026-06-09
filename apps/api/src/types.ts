export type User = {
  id: string;
  email: string;
  displayName: string;
  passwordHash: string;
  totpSecret: string;
  totpConfirmedAt?: string;
  recoveryCodeHashes: string[];
  createdAt: string;
  lastLoginAt?: string;
};

export type LoginChallenge = {
  id: string;
  userId: string;
  requestId: string;
  createdAt: string;
  expiresAt: string;
  consumedAt?: string;
  ipHash: string;
  userAgentHash: string;
};

export type AuditOutcome = "success" | "failure";

export type ChainMode = "evm" | "simulated" | "failed";

export type AuthAudit = {
  id: string;
  userId?: string;
  userCommitment: string;
  factorCommitment: string;
  requestCommitment: string;
  eventHash: string;
  outcome: AuditOutcome;
  reason?: string;
  occurredAt: string;
  ipHash: string;
  userAgentHash: string;
  txHash: string;
  chainMode: ChainMode;
  blockNumber?: number;
  anchorError?: string;
};

export type Database = {
  users: User[];
  challenges: LoginChallenge[];
  audits: AuthAudit[];
};
