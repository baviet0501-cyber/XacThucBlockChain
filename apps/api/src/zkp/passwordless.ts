import * as snarkjs from "snarkjs";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { sha256Hex, randomToken } from "../security.js";
import { config } from "../config.js";
import { AppError } from "@blockchain-mfa/shared";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// ─── Types ──────────────────────────────────────────

export interface ZKPassProof {
  pi_a: [string, string];
  pi_b: [[string, string], [string, string]];
  pi_c: [string, string];
  pub_signals: string[];
}

export interface ZKPassPublicSignals {
  commitment: string;
  authHash: string;
  uid: string;
  nonce: string;
}

const FIELD_PRIME = BigInt(
  "21888242871839275222246405745257275088548364400416034343698204186575808495617"
);

// ─── Verification Key ───────────────────────────────

let _vKey: any = null;

function getVerificationKey(): any {
  if (_vKey) return _vKey;

  // Look for verification_key.json in multiple locations
  const possiblePaths = [
    path.join(__dirname, "../../../zkp/build/verification_key.json"),
    path.join(__dirname, "../../../zkp/verification_key.json"),
    path.join(process.cwd(), "zkp/build/verification_key.json"),
    path.join(process.cwd(), "zkp/verification_key.json"),
    path.join(process.cwd(), "../../zkp/build/verification_key.json"),
    path.join(process.cwd(), "../../zkp/verification_key.json"),
  ];

  for (const p of possiblePaths) {
    if (fs.existsSync(p)) {
      _vKey = JSON.parse(fs.readFileSync(p, "utf8"));
      return _vKey;
    }
  }

  // No verification key found. Dev may still use stub verification; every
  // non-dev path must fail closed.
  console.warn("⚠️  ZK verification key not found.");
  return null;
}

export function hasVerificationKey(): boolean {
  return Boolean(getVerificationKey());
}

// ─── Key Derivation ─────────────────────────────────

/**
 * Derive a private key from a UID and master secret
 * In production, this would use a proper KDF (e.g., Argon2)
 */
export function derivePrivateKey(uid: string, masterSecret: string): string {
  const hash = sha256Hex(uid + ":" + masterSecret);
  // Convert to field element (mod BN128 field prime)
  const keyBigInt = BigInt("0x" + hash) % FIELD_PRIME;
  return keyBigInt.toString();
}

function canonicalizeUid(uid: string): string {
  return uid.trim().toLowerCase();
}

export function normalizeUidToField(uid: string): string {
  const digest = sha256Hex(canonicalizeUid(uid));
  return (BigInt("0x" + digest) % FIELD_PRIME).toString();
}

export function isDecimalFieldElement(value: string): boolean {
  if (!/^(0|[1-9]\d*)$/.test(value)) return false;
  try {
    const asBigInt = BigInt(value);
    return asBigInt >= 0n && asBigInt < FIELD_PRIME;
  } catch {
    return false;
  }
}

/**
 * Compute the commitment (what gets stored on-chain)
 * commitment = Poseidon(privateKey, uid) — simulated off-chain with SHA256
 */
export function computeCommitment(privateKey: string, uid: string): string {
  return "0x" + sha256Hex(privateKey + ":" + uid);
}

/**
 * Generate a fresh nonce for each challenge
 */
export function generateNonce(): string {
  return BigInt("0x" + randomToken(16)).toString();
}

// ─── Proof Verification ─────────────────────────────

/**
 * Verify a ZKPass proof
 * @param proof The Groth16 proof from the client
 * @param uid The user's UID
 * @param nonce The nonce that was issued for this challenge
 * @param expectedCommitment The commitment registered on the factor (for dev stub)
 * @returns Whether the proof is valid
 */
export async function verifyZKPassProof(
  proof: ZKPassProof,
  uid: string,
  nonce: string,
  expectedCommitment: string
): Promise<boolean> {
  const stubProof = isStubProof(proof);

  if (config.isRealZkPassProofMode && stubProof) {
    return false;
  }

  if (config.allowDevStubs && !config.isStrictBlockchainMode && stubProof) {
    return stubVerify(proof, uid, nonce, expectedCommitment);
  }

  const vKey = getVerificationKey();

  // If no verification key, allow stub only in explicit development mode.
  if (!vKey) {
    if (!config.allowDevStubs) {
      throw new AppError("ZK_001", 503, "ZK verification key is required outside development");
    }
    if (config.isStrictBlockchainMode) {
      throw new AppError("ZK_001", 503, "ZK verification key is required in strict blockchain mode");
    }
    return stubVerify(proof, uid, nonce, expectedCommitment);
  }

  try {
    const publicSignals = proof.pub_signals;

    if (publicSignals.length < 4) {
      return false;
    }

    if (!isDecimalFieldElement(expectedCommitment) || publicSignals[0] !== expectedCommitment) {
      return false;
    }

    if (publicSignals[2] !== normalizeUidToField(uid)) {
      return false;
    }

    if (!isDecimalFieldElement(nonce) || publicSignals[3] !== nonce) {
      return false;
    }

    // Verify the Groth16 proof
    const result = await snarkjs.groth16.verify(vKey, publicSignals, {
      pi_a: proof.pi_a,
      pi_b: proof.pi_b,
      pi_c: proof.pi_c,
    });

    return result;
  } catch (err) {
    console.error("ZK proof verification error:", err);
    return false;
  }
}

function isStubProof(proof: ZKPassProof): boolean {
  return (
    proof.pi_a[0] === "0" &&
    proof.pi_a[1] === "0" &&
    proof.pi_b[0][0] === "0" &&
    proof.pi_b[0][1] === "0" &&
    proof.pi_b[1][0] === "0" &&
    proof.pi_b[1][1] === "0" &&
    proof.pi_c[0] === "0" &&
    proof.pi_c[1] === "0"
  );
}

// ─── Stub Verification (Development) ────────────────

/**
 * Stub verification for development without a real proving key.
 *
 * DEV-ONLY: the server cannot prove the prover owns the private key without a real
 * Groth16 circuit (it never sees the private key — that's the point of ZK). The only
 * meaningful off-chain check we can do is that the commitment in the proof's public
 * signals matches the commitment registered for this factor. This prevents random
 * garbage from passing, but is NOT a security boundary. Production requires the real
 * circuit + verification key (see zkp/build/verification_key.json).
 */
function stubVerify(
  proof: ZKPassProof,
  _uid: string,
  _nonce: string,
  expectedCommitment: string
): boolean {
  try {
    const publicSignals = proof.pub_signals;

    if (!publicSignals || publicSignals.length < 2) {
      return false;
    }

    const commitment = publicSignals[0];

    const isValidCommitment = /^0x[a-f0-9]{64}$/i.test(commitment);

    return isValidCommitment && commitment === expectedCommitment;
  } catch {
    return false;
  }
}

// ─── Test Helpers ────────────────────────────────────

/**
 * Generate a stub proof for testing (development only)
 */
export function generateStubProof(
  uid: string,
  nonce: string
): ZKPassProof {
  const privateKey = derivePrivateKey(uid, "stub-secret");
  const commitment = computeCommitment(privateKey, uid);
  const authHash = "0x" + sha256Hex(privateKey + ":" + nonce);

  return {
    pi_a: ["0", "0"],
    pi_b: [["0", "0"], ["0", "0"]],
    pi_c: ["0", "0"],
    pub_signals: [commitment, authHash],
  };
}
