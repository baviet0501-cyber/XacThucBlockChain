/**
 * ZKPass browser-side proof generation
 *
 * In full production, this uses snarkjs to generate Groth16 proofs.
 * For development, we use a stub that simulates the proof.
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

// ─── Key Derivation ─────────────────────────────────

/**
 * Derive a private key from a UID and master secret
 * Uses SHA256 (in production, you'd use Argon2/scrypt)
 */
export function deriveKey(uid: string, masterSecret: string): string {
  const hash = sha256Hex(uid + ":" + masterSecret);
  // Mod BN128 field prime to get a valid field element
  const fieldPrime = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  const keyBigInt = BigInt("0x" + hash) % fieldPrime;
  return keyBigInt.toString();
}

// ─── Proof Generation ───────────────────────────────

/**
 * Generate a ZKPass proof
 *
 * In production, this calls snarkjs.groth16.fullProve() with:
 *   - passwordless.wasm (witness generator)
 *   - passwordless_final.zkey (proving key)
 *
 * For development, we return a stub proof.
 */
export async function generateZKPassProof(
  uid: string,
  nonce: string,
  privateKey: string
): Promise<ZKPassProof> {
  // Try to use real snarkjs if available
  try {
    const snarkjs = await import("snarkjs");

    const circuitWasm = "/zkp/passwordless.wasm";
    const provingKey = "/zkp/passwordless_final.zkey";

    const result = await (snarkjs as any).groth16.fullProve(
      {
        uid: uid,
        nonce: nonce,
        privateKey: privateKey,
      },
      circuitWasm,
      provingKey
    );

    const proof = result.proof;
    const publicSignals = result.publicSignals;

    // snarkjs returns tuples with 3 elements (includes 1 for proof system)
    // We only need the first 2 for the verification contract
    return {
      pi_a: [proof.pi_a[0] as string, proof.pi_a[1] as string] as [string, string],
      pi_b: [
        [proof.pi_b[0][0] as string, proof.pi_b[0][1] as string],
        [proof.pi_b[1][0] as string, proof.pi_b[1][1] as string],
      ] as [[string, string], [string, string]],
      pi_c: [proof.pi_c[0] as string, proof.pi_c[1] as string] as [string, string],
      pub_signals: publicSignals as string[],
    };
  } catch {
    // Fallback to stub for development
    return generateStubProof(uid, nonce, privateKey);
  }
}

// ─── Stub Proof (Development) ───────────────────────

function generateStubProof(
  uid: string,
  nonce: string,
  privateKey: string
): ZKPassProof {
  const commitment = "0x" + sha256Hex(privateKey + ":" + uid);
  const authHash = "0x" + sha256Hex(privateKey + ":" + nonce);

  return {
    pi_a: ["0", "0"],
    pi_b: [["0", "0"], ["0", "0"]],
    pi_c: ["0", "0"],
    pub_signals: [commitment, authHash],
  };
}
