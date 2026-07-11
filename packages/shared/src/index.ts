// ─── Enums ───────────────────────────────────────────

export enum UserRole {
  Owner = "owner",
  Admin = "admin",
  Member = "member",
  Viewer = "viewer",
}

export enum FactorType {
  Password = "password",
  Totp = "totp",
  ZkPasswordless = "zk_passwordless",
  ZkTotp = "zk_totp",
}

export enum FactorStatus {
  Pending = "pending",
  PendingChainConfirm = "pending_chain_confirm",
  PendingRevoke = "pending_revoke",
  ChainFailed = "chain_failed",
  Active = "active",
  Revoked = "revoked",
}

export enum ChallengeStatus {
  Pending = "pending",
  Verified = "verified",
  Failed = "failed",
  Expired = "expired",
}

export enum AuthEventOutcome {
  Success = "success",
  Failure = "failure",
}

export enum AuditAnchorStatus {
  Queued = "queued",
  Anchored = "anchored",
  Simulated = "simulated",
  Failed = "failed",
}

// ─── Error Codes ────────────────────────────────────

export const ErrorCodes = {
  // Auth
  AUTH_001: "Invalid credentials",
  AUTH_002: "Account locked",
  AUTH_003: "Email already registered",
  AUTH_004: "Invalid or expired challenge",
  AUTH_005: "MFA required",
  AUTH_006: "Invalid MFA token",
  AUTH_007: "Challenge expired",
  AUTH_008: "Too many MFA attempts",

  // Factor
  FACTOR_001: "Factor not found",
  FACTOR_002: "Factor already active",
  FACTOR_003: "Factor not owned by user",
  FACTOR_004: "Invalid TOTP token",
  FACTOR_005: "Invalid ZK proof",
  FACTOR_006: "Invalid Merkle proof",
  FACTOR_007: "Circuit version not supported",
  FACTOR_008: "Active factor already exists — revoke it first",

  // ZK
  ZK_001: "Proving key not found",
  ZK_002: "Verification failed",
  ZK_003: "Invalid UID format",
  ZK_004: "UID already registered",

  // Blockchain
  BLOCKCHAIN_001: "Contract not deployed",
  BLOCKCHAIN_002: "Transaction failed",
  BLOCKCHAIN_003: "Network not connected",

  // Rate limit
  RATE_001: "Rate limit exceeded",
} as const;

export type ErrorCode = keyof typeof ErrorCodes;

// ─── API Types ──────────────────────────────────────

export interface PublicUser {
  id: string;
  email: string;
  displayName: string;
  roles: UserRole[];
  mfaEnabled: boolean;
  createdAt: string;
  lastLoginAt: string | null;
}

export interface FactorInfo {
  id: string;
  type: FactorType;
  status: FactorStatus;
  label: string | null;
  /** Public classification only; the internal wallet binding identifier is never serialized. */
  walletBound: boolean;
  confirmedAt: string | null;
  createdAt: string;
}

export interface TotpEnrollment {
  factorId: string;
  secret: string;
  qrCode: string;
  recoveryCodes: string[];
}

export interface ZkProofData {
  pi_a: [string, string];
  pi_b: [[string, string], [string, string]];
  pi_c: [string, string];
  pub_signals: string[];
}

export interface MerkleProofData {
  leafHash: string;
  branchHashes: string[];
  pathIndices: number[];
  root: string;
}

export interface AuthTokens {
  accessToken: string;
  refreshToken: string;
}

export interface PaginatedResponse<T> {
  data: T[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

export interface AuditEventResponse {
  id: string;
  eventType: string;
  actor: { id: string; email: string } | null;
  outcome: AuthEventOutcome;
  reason: string | null;
  anchorStatus: AuditAnchorStatus;
  txHash: string | null;
  proofHash: string | null;
  merkleRoot: string | null;
  createdAt: string;
}

export interface AuditStatsResponse {
  totalEvents: number;
  successRate: number;
  anchoredCount: number;
  simulatedCount: number;
  failedCount: number;
  retryDueCount: number;
  retryScheduledCount: number;
  queuedCount: number;
  eventsByType: Record<string, number>;
  eventsByDay: Array<{ date: string; count: number }>;
}

export interface BlockchainStatusResponse {
  connected: boolean;
  chainId: number | null;
  blockNumber: number | null;
  anchorMode: "evm" | "simulated" | "off";
  contracts: Array<{
    name: string;
    address: string;
    deployed: boolean;
  }>;
}

// ─── Request Types ──────────────────────────────────

export interface RegisterRequest {
  email: string;
  password: string;
  displayName: string;
}

export interface LoginRequest {
  email: string;
  password: string;
}

export interface PasswordResetRequest {
  email: string;
}

export interface PasswordResetConfirmRequest {
  email: string;
  otp: string;
  password: string;
}

export interface VerifyChallengeRequest {
  challengeId: string;
  factorId: string;
  token: string;
  proofData?: ZkProofData;
  merkleProof?: MerkleProofData;
}

export interface RefreshRequest {
  refreshToken?: string;
}

export interface TotpEnrollRequest {
  label?: string;
}

export interface TotpConfirmRequest {
  factorId: string;
  token: string;
}

export interface ZkPassEnrollRequest {
  uid: string;
  commitment: string;
  publicKey?: string;
  circuitVersion: string;
  verifierAddress?: string;
}

export interface ZkAuthEnrollRequest {
  merkleRoot: string;
  baseStep: number;
  circuitVersion: string;
  verifierAddress?: string;
}

export interface ZkAuthEnrollResponse {
  factorId: string;
  status: FactorStatus;
  confirmationNonce: string;
}

export interface ZkAuthTreeResponse {
  factorId: string;
  merkleRoot: string | null;
  storageUri: string | null;
}

export interface ZkAuthConfirmRequest {
  factorId: string;
  timestep: number;
  proof: ZkProofData;
}

export interface ZkPassChallengeRequest {
  uid: string;
  challengeId: string;
}

export interface ZkAuthChallengeRequest {
  challengeId: string;
  factorId: string;
}

// Legacy values remain in the shared client contract until the web migration lands.
// The API itself accepts only `enroll` and `revoke` wallet challenges.
export type WalletChallengePurpose = "enroll" | "revoke" | "bind" | "login" | "rebind";

export interface WalletChallengeRequest {
  address: string;
  purpose: WalletChallengePurpose;
  mfaChallengeId?: string;
  recoveryToken?: string;
}

export interface WalletChallengeResponse {
  challengeId: string;
  address: string;
  purpose: WalletChallengePurpose;
  message: string;
  expiresAt: string;
}

export interface VerifyWalletChallengeRequest {
  challengeId: string;
  address: string;
  signature: string;
}

export interface VerifyWalletChallengeResponse {
  walletProofToken: string;
  purpose: WalletChallengePurpose;
  address: string;
}

export interface WalletMfaEnrollChallengeResponse {
  enrollmentId: string;
  userId: string;
  address: string;
  uid: string;
  zkpassNonce: string;
  zkauthNonce: string;
}

export interface WalletMfaPrepareRequest {
  enrollmentId: string;
  walletProofToken: string;
  ciphertext: string;
  commitment: string;
  merkleRoot: string;
  baseStep: number;
  zkauthTimestep: number;
  zkpassProof: ZkProofData;
  zkauthProof: ZkProofData;
  zkpassCircuitVersion: "v1.0.0";
  zkauthCircuitVersion: "v1.0.0";
}

export interface WalletMfaPrepareResponse {
  enrollmentId: string;
  walletAddress: string;
  chainId: 300;
  requiresTransactions: boolean;
  commitment: string;
  uidHash: string;
  merkleRoot: string;
  commitmentRegistryAddress?: string;
  merkleRootRegistryAddress?: string;
}

export interface WalletMfaCompleteRequest {
  enrollmentId: string;
  commitmentTxHash?: string;
  rootTxHash?: string;
}

export interface WalletMfaStartResponse {
  flowId: string;
  encryptedBundle: string;
  scheme: "x25519-xsalsa20-poly1305";
  version: 1;
  zkpass: { uid: string; nonce: string; commitment: string };
  zkauth: { nonce: string; merkleRoot: string; timestep: number };
}

// ─── Response Types ─────────────────────────────────

export type LoginResponse =
  | {
      status: "requires_mfa";
      challengeId: string;
      factors: FactorInfo[];
      expiresAt: string;
    }
  | {
      status: "authenticated";
      accessToken: string;
      user: PublicUser;
    }
  | {
      /** @deprecated Task 2 removes wallet-setup behavior. */
      status: "requires_wallet_enrollment";
      setupToken: string;
    };

export type RegisterResponse =
  | {
      user: PublicUser;
      status: "registered";
    }
  | {
      /** @deprecated Task 2 removes wallet-setup behavior. */
      user: PublicUser;
      status: "requires_wallet_enrollment";
      setupToken: string;
      accessToken?: string;
      totpEnrollment?: TotpEnrollment;
    };

export interface PasswordResetRequestResponse {
  status: "accepted";
  devOtp?: string;
}

export interface RefreshResponse {
  accessToken: string;
}

export interface HealthResponse {
  status: "ok" | "degraded";
  timestamp: string;
  database: "connected" | "disconnected";
  redis: "connected" | "disconnected" | "memory";
  blockchain: "connected" | "simulated" | "disconnected";
}

// ─── Config & Constants ─────────────────────────────

export const TOTP_DIGITS = 6;
export const TOTP_STEP = 30;
export const TOTP_WINDOW = 1;
export const RECOVERY_CODES_COUNT = 8;
export const CHALLENGE_TTL_MINUTES = 5;
export const SESSION_TTL_DAYS = 30;

export function normalizeZkPassUid(uid: string): string {
  return uid.trim().toLowerCase();
}
export const MAX_MFA_ATTEMPTS = 5;
export const RATE_LIMIT_WINDOW_MS = 60_000;
export const RATE_LIMIT_MAX_REQUESTS = 300;
export const PASSWORD_MIN_LENGTH = 8;
export const ZK_MERKLE_TREE_DEPTH = 8;
export const ZK_TOTP_TIMESTEPS = 256;

// ─── Custom Error Class ─────────────────────────────

export class AppError extends Error {
  constructor(
    public code: ErrorCode,
    public statusCode: number = 400,
    message?: string,
    public details?: unknown
  ) {
    super(message || ErrorCodes[code]);
    this.name = "AppError";
  }
}
