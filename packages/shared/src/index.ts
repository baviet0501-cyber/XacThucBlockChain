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
  UpgradeRequired = "upgrade_required",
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
  FACTOR_009: "zkAuth epoch continuity proof failed",
  FACTOR_010: "Legacy zkAuth factor requires re-enrollment",

  // Recovery
  RECOVERY_001: "Invalid or exhausted recovery code",
  RECOVERY_002: "Recovery codes are not available",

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
  zkAuthEpoch?: number;
  zkAuthBaseStep?: number;
  zkAuthExpiresAt?: string;
  zkAuthPayloadVersion?: number;
}

export interface ZkProofData {
  pi_a: [string, string];
  pi_b: [[string, string], [string, string]];
  pi_c: [string, string];
  pub_signals: string[];
}

export interface EncryptedFactorEnvelope {
  ciphertext: string;
  scheme: "x25519-xsalsa20-poly1305";
  version: 1;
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

export interface ZkPassEnrollRequest {
  uid: string;
  commitment: string;
  publicKey?: string;
  circuitVersion: string;
  verifierAddress?: string;
  walletProofToken: string;
  enrollmentId: string;
  proof: ZkProofData;
  credentialEnvelope: EncryptedFactorEnvelope;
  chainTxHash?: string;
}

export type ZkPassEnrollmentChallengeRequest = Record<string, never>;

export interface ZkPassEnrollmentChallengeResponse {
  enrollmentId: string;
  uid: string;
  nonce: string;
  expiresAt: string;
}

export interface ZkAuthEnrollRequest {
  merkleRoot: string;
  baseStep: number;
  payloadVersion: 2;
  circuitVersion: string;
  verifierAddress?: string;
  walletProofToken: string;
  credentialEnvelope: EncryptedFactorEnvelope;
  chainTxHash?: string;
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

export interface EnrollmentMetadataResponse {
  chainId: number;
  requiresClientTransactions: boolean;
  commitmentRegistryAddress?: string;
  merkleRootRegistryAddress?: string;
}

export interface ZkPassChallengeResponse {
  nonce: string;
  uid: string;
  commitment: string;
  credentialEnvelope: EncryptedFactorEnvelope;
  provingKeyURI: string;
  circuitWasmURI: string;
  expiresAt: string;
}

export interface ZkAuthVerifyChallengeResponse {
  mode: "verify";
  nonce: string;
  timestep: number;
  merkleRoot: string;
  baseStep: number;
  epoch: number;
  payloadVersion: number;
  credentialEnvelope: EncryptedFactorEnvelope;
  expiresAt: string;
  /** The API's clock; browsers derive timesteps from it instead of Date.now(). */
  serverTime?: string;
}

/**
 * Which leaf of the enrolled epoch the continuity proof must open.
 * "live" — the epoch is still running, so the user's current code is a leaf and
 * the neighbouring steps are accepted for clock skew.
 * "sampled" — the epoch has expired, so the server names one leaf at random and
 * only that leaf is accepted. The browser derives its code from the stored secret.
 */
export type ZkAuthLeafProofMode = "live" | "sampled";

export interface ZkAuthRotateChallengeResponse {
  mode: "rotate";
  rotationChallengeId: string;
  nonce: string;
  timestep: number;
  currentRoot: string;
  currentBaseStep: number;
  currentEpoch: number;
  nextBaseStep: number;
  nextEpoch: number;
  /** Leaf of the CURRENT (enrolled) epoch the continuity proof must open. */
  continuityStep: number;
  continuityMode: ZkAuthLeafProofMode;
  payloadVersion: number;
  credentialEnvelope: EncryptedFactorEnvelope;
  expiresAt: string;
  /** The API's clock; browsers derive timesteps from it instead of Date.now(). */
  serverTime?: string;
}

export type ZkAuthChallengeResponse =
  | ZkAuthVerifyChallengeResponse
  | ZkAuthRotateChallengeResponse;

export interface ZkAuthRotationPrepareRequest {
  factorId: string;
  walletProofToken: string;
}

export type ZkAuthRotationPrepareResponse = ZkAuthRotateChallengeResponse;

export interface ZkAuthRotationSubmitRequest {
  factorId: string;
  rotationChallengeId: string;
  newRoot: string;
  newBaseStep: number;
  newEpoch: number;
  timestep: number;
  proof: ZkProofData;
  /**
   * Membership proof against the CURRENT root. Without it the new root is a
   * value the caller chose freely, so rotation would prove no possession of the
   * enrolled factor at all.
   */
  continuityProof: ZkProofData;
  credentialEnvelope: EncryptedFactorEnvelope;
}

export interface ZkAuthRotationResponse {
  status: "rotated";
  factorId: string;
  merkleRoot: string;
  baseStep: number;
  epoch: number;
  previousRootValidUntil: string;
}

export interface ZkAuthLoginRotationRequest extends ZkAuthRotationSubmitRequest {
  challengeId: string;
}

export interface FactorAuthenticationResponse {
  status: "authenticated";
  accessToken: string;
  user: PublicUser;
}

/**
 * Last resort for a user who can satisfy the password step but can no longer
 * satisfy any ZK factor — a lost wallet, a wallet that no longer supports
 * eth_decrypt, or a legacy payload-v1 factor whose tree has expired.
 *
 * Deliberately issues NO token. It tears the ZK factors down and the user then
 * signs in with the password alone, so a redeemed recovery code can never stand
 * in for a second factor.
 */
export interface RecoveryResetFactorsRequest {
  challengeId: string;
  recoveryCode: string;
}

export interface RecoveryResetFactorsResponse {
  status: "factors_reset";
  factorsRevoked: number;
  walletUnbound: boolean;
}

export interface RecoveryCodesResponse {
  recoveryCodes: string[];
}

export interface ZkAuthConfirmRequest {
  factorId: string;
  timestep: number;
  proof: ZkProofData;
}

export interface ZkPassChallengeRequest {
  challengeId: string;
  factorId: string;
  walletProofToken: string;
}

export interface ZkAuthChallengeRequest {
  challengeId: string;
  factorId: string;
  walletProofToken: string;
}

export type WalletChallengePurpose = "enroll" | "revoke" | "rotate" | "login";

export type WalletChallengeRequest =
  | { address: string; purpose: "enroll" | "revoke" | "rotate" }
  | { address: string; purpose: "login"; mfaChallengeId: string };

export interface WalletChallengeResponse {
  challengeId: string;
  address: string;
  purpose: WalletChallengePurpose;
  chainId: number;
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
  mfaChallengeId?: string;
}

// ─── Response Types ─────────────────────────────────

export type LoginResponse =
  | {
      status: "requires_mfa";
      challengeId: string;
      factors: FactorInfo[];
      walletChainId: number;
      expiresAt: string;
    }
  | {
      status: "authenticated";
      accessToken: string;
      user: PublicUser;
    };

export interface RegisterResponse {
  user: PublicUser;
  status: "registered";
}

export interface PasswordResetRequestResponse {
  status: "accepted";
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

/** BN254 (alt_bn128) scalar field prime — the field every Groth16 signal lives in. */
export const BN254_FIELD_PRIME = BigInt(
  "21888242871839275222246405745257275088548364400416034343698204186575808495617"
);

const CANONICAL_FIELD_ELEMENT_PATTERN = /^(0|[1-9][0-9]*)$/;

/**
 * Canonical BN254 field element: decimal digits, no leading zeros, < p.
 * snarkjs reduces proof signals mod p before verifying, so "x + p" and
 * leading-zero aliases of x all verify as x — but the API compares and stores
 * roots as STRINGS. Accepting a non-canonical alias therefore verifies today
 * and strands the factor forever, because the browser only ever regenerates
 * the canonical form. Every externally supplied field element must pass this.
 */
export function isCanonicalFieldElement(value: string): boolean {
  return CANONICAL_FIELD_ELEMENT_PATTERN.test(value) && BigInt(value) < BN254_FIELD_PRIME;
}

/** Parse any BigInt-accepted encoding into the canonical form, or null. */
export function toCanonicalFieldElement(value: string): string | null {
  try {
    const parsed = BigInt(value);
    if (parsed < 0n || parsed >= BN254_FIELD_PRIME) return null;
    return parsed.toString();
  } catch {
    return null;
  }
}
/**
 * How many 30-second steps a submitted zkAuth timestep may differ from the
 * verifier's clock. Freshness comes from the single-use challenge nonce, not
 * the timestep, so this window only absorbs device clock skew plus the time
 * MetaMask prompts keep a flow open. The continuity-proof leaf window is NOT
 * governed by this constant — that gate stays deliberately narrow.
 */
export const ZK_TOTP_SKEW_STEPS = 2;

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
