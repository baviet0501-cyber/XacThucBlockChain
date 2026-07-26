import * as snarkjs from "snarkjs";
import { AppError, isCanonicalFieldElement } from "@blockchain-mfa/shared";
import { loadVerificationKey } from "./verification-keys.js";

export interface ZkAuthGroth16Proof {
  pi_a: [string, string];
  pi_b: [[string, string], [string, string]];
  pi_c: [string, string];
  pub_signals: string[];
}

export interface ZkAuthPublicSignals {
  /**
   * Poseidon(root, timestep, nonce) — a binding over the PUBLIC inputs only.
   * The circuit's signal is historically named `nullifier`, but it derives
   * from nothing private, so it cannot mark anything as spent; calling it a
   * nullifier here would overclaim.
   */
  proofBinding: string;
  root: string;
  timestep: string;
  nonce: string;
  snarkSignals: string[];
}

let vKey: unknown | null = null;

function getVerificationKey(): unknown | null {
  if (!vKey) vKey = loadVerificationKey("zkauth_verification_key.json");
  return vKey;
}

export function normalizeZkAuthPublicSignals(signals: string[]): ZkAuthPublicSignals | null {
  if (signals.length !== 4) return null;
  // snarkjs reduces signals mod p before verifying, so "x + p" and
  // leading-zero aliases of x verify identically — while every comparison and
  // DB write in this API treats them as distinct strings. Reject aliases here.
  if (!signals.every(isCanonicalFieldElement)) return null;

  // snarkjs/circom public signal order: outputs first, then public inputs.
  const [proofBinding, root, timestep, nonce] = signals;
  return {
    proofBinding,
    root,
    timestep,
    nonce,
    snarkSignals: [proofBinding, root, timestep, nonce],
  };
}

export async function verifyZkAuthGroth16Proof(
  proof: ZkAuthGroth16Proof,
  expectedRoot: string,
  expectedTimestep: number,
  expectedNonce: string
): Promise<boolean> {
  const signals = normalizeZkAuthPublicSignals(proof.pub_signals);
  if (!signals) return false;
  if (signals.root !== expectedRoot) return false;
  if (signals.timestep !== String(expectedTimestep)) return false;
  if (signals.nonce !== expectedNonce) return false;

  const key = getVerificationKey();
  if (!key) {
    throw new AppError("ZK_001", 503, "zkAuth verification key is required");
  }

  try {
    return await snarkjs.groth16.verify(key, signals.snarkSignals, {
      pi_a: proof.pi_a,
      pi_b: proof.pi_b,
      pi_c: proof.pi_c,
    });
  } catch (err) {
    console.error("zkAuth proof verification error:", err);
    return false;
  }
}
