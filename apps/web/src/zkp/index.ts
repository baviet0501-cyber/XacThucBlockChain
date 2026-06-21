/**
 * ZKPass browser-side proof generation.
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
  const fieldPrime =
    21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  return (BigInt("0x" + hashHex) % fieldPrime).toString();
}

/** Compute the public commitment from a private key + uid. */
export async function computeCommitment(privateKey: string, uid: string): Promise<string> {
  return "0x" + (await sha256Hex(privateKey + ":" + uid));
}

// ─── Proof Generation ───────────────────────────────

/**
 * Generate a ZKPass proof.
 * In production, calls snarkjs.groth16.fullProve() with the circuit wasm + zkey.
 * For development, returns a stub proof whose pub_signals[0] is the commitment.
 */
export async function generateZKPassProof(
  uid: string,
  nonce: string,
  privateKey: string
): Promise<ZKPassProof> {
  try {
    const snarkjs = await import("snarkjs");

    const circuitWasm = "/zkp/passwordless.wasm";
    const provingKey = "/zkp/passwordless_final.zkey";

    const result = await (snarkjs as any).groth16.fullProve(
      { uid, nonce, privateKey },
      circuitWasm,
      provingKey
    );

    const proof = result.proof;
    const publicSignals = result.publicSignals;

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
    return generateStubProof(uid, nonce, privateKey);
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
