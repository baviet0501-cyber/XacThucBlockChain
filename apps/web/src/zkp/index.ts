/**
 * ZKPass browser-side proof generation.
 *
 * In full production, this uses snarkjs to generate Groth16 proofs.
 * Development may fall back to a stub proof when local proving assets are absent.
 */

import { sha256Hex } from "../crypto";

// ─── Types ──────────────────────────────────────────

export interface ZKPassProof {
  pi_a: [string, string];
  pi_b: [[string, string], [string, string]];
  pi_c: [string, string];
  pub_signals: string[];
}

export interface ZKPassGenerateInput {
  uid: string;
  nonce: string;
  privateKey: string;
}

const FIELD_PRIME =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

function canonicalizeUid(uid: string): string {
  return uid.trim().toLowerCase();
}

export async function normalizeUidToField(uid: string): Promise<string> {
  const digest = await sha256Hex(canonicalizeUid(uid));
  return (BigInt("0x" + digest) % FIELD_PRIME).toString();
}

function useRealProofs() {
  return import.meta.env.VITE_ZKPASS_REAL_PROOFS === "true";
}

function isDecimalString(value: string): boolean {
  return /^(0|[1-9]\d*)$/.test(value);
}

async function fullProveZKPass(
  uid: string,
  nonce: string,
  privateKey: string
) {
  const snarkjs = await import("snarkjs");
  const circuitWasm = "/zkp/passwordless.wasm";
  const provingKey = "/zkp/passwordless_final.zkey";

  return (snarkjs as any).groth16.fullProve(
    {
      uid: await normalizeUidToField(uid),
      nonce,
      privateKey,
    },
    circuitWasm,
    provingKey
  );
}

function formatZKPassProof(result: any): ZKPassProof {
  const proof = result.proof;
  return {
    pi_a: [proof.pi_a[0] as string, proof.pi_a[1] as string],
    pi_b: [
      [proof.pi_b[0][0] as string, proof.pi_b[0][1] as string],
      [proof.pi_b[1][0] as string, proof.pi_b[1][1] as string],
    ],
    pi_c: [proof.pi_c[0] as string, proof.pi_c[1] as string],
    pub_signals: (result.publicSignals as unknown[]).map(String),
  };
}

/** Always use the production Groth16 circuit, including during wallet-bound enrollment/login. */
export async function generateRealZKPassProof(
  uid: string,
  nonce: string,
  privateKey: string
): Promise<ZKPassProof> {
  try {
    return formatZKPassProof(await fullProveZKPass(uid, nonce, privateKey));
  } catch (error) {
    throw new Error(error instanceof Error ? `ZKPass proof generation failed: ${error.message}` : "ZKPass proof generation failed");
  }
}

// ─── Key Derivation ─────────────────────────────────

/**
 * Derive a private key from a UID and a user-chosen passphrase using PBKDF2
 * (Web Crypto). The passphrase is NEVER sent to the server.
 */
export async function deriveKey(uid: string, passphrase: string): Promise<string> {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    { name: "PBKDF2" },
    false,
    ["deriveBits"]
  );
  const derived = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: enc.encode(uid),
      iterations: 100_000,
      hash: "SHA-256",
    },
    keyMaterial,
    256
  );
  const hashHex = Array.from(new Uint8Array(derived))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  // Reduce to a valid BN254 field element for snarkjs compatibility.
  return (BigInt("0x" + hashHex) % FIELD_PRIME).toString();
}

/** Compute the public commitment from a private key + uid. */
export async function computeCommitment(privateKey: string, uid: string): Promise<string> {
  if (useRealProofs()) {
    const result = await fullProveZKPass(uid, "0", privateKey);
    const commitment = result.publicSignals?.[0];
    if (typeof commitment !== "string" || !isDecimalString(commitment)) {
      throw new Error("ZKPass commitment generation failed");
    }
    return commitment;
  }
  return "0x" + (await sha256Hex(privateKey + ":" + uid));
}

// ─── Proof Generation ───────────────────────────────

/**
 * Generate a ZKPass proof.
 * In production, calls snarkjs.groth16.fullProve() with the circuit wasm + zkey.
 * Development may fall back to a stub proof whose pub_signals[0] is the commitment.
 */
export async function generateZKPassProof(
  uid: string,
  nonce: string,
  privateKey: string
): Promise<ZKPassProof> {
  // ponytail: current enrolled commitments are SHA-256 stub commitments, not the
  // Poseidon outputs from passwordless.circom. Keep client/server on stub mode
  // unless we explicitly turn on the real circuit rollout end-to-end.
  if (!useRealProofs()) {
    return generateStubProof(uid, nonce, privateKey);
  }

  try {
    return formatZKPassProof(await fullProveZKPass(uid, nonce, privateKey));
  } catch (err) {
    throw new Error(
      err instanceof Error
        ? `ZKPass proof generation failed: ${err.message}`
        : "ZKPass proof generation failed"
    );
  }
}

// ─── Stub Proof (Development) ───────────────────────

async function generateStubProof(
  uid: string,
  nonce: string,
  privateKey: string
): Promise<ZKPassProof> {
  const commitment = await computeCommitment(privateKey, uid);
  const authHash = "0x" + (await sha256Hex(privateKey + ":" + nonce));

  return {
    pi_a: ["0", "0"],
    pi_b: [["0", "0"], ["0", "0"]],
    pi_c: ["0", "0"],
    pub_signals: [commitment, authHash],
  };
}
