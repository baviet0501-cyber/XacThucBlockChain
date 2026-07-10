/** Wallet-bound ZKPass browser proof generation. Real Groth16 only. */
import { sha256Hex } from "../crypto";

export interface ZKPassProof {
  pi_a: [string, string];
  pi_b: [[string, string], [string, string]];
  pi_c: [string, string];
  pub_signals: string[];
}

const FIELD_PRIME =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

export async function normalizeUidToField(uid: string): Promise<string> {
  const digest = await sha256Hex(uid.trim().toLowerCase());
  return (BigInt(`0x${digest}`) % FIELD_PRIME).toString();
}

function formatProof(result: any): ZKPassProof {
  const proof = result.proof;
  return {
    pi_a: [String(proof.pi_a[0]), String(proof.pi_a[1])],
    pi_b: [
      [String(proof.pi_b[0][0]), String(proof.pi_b[0][1])],
      [String(proof.pi_b[1][0]), String(proof.pi_b[1][1])],
    ],
    pi_c: [String(proof.pi_c[0]), String(proof.pi_c[1])],
    pub_signals: (result.publicSignals as unknown[]).map(String),
  };
}

export async function generateRealZKPassProof(
  uid: string,
  nonce: string,
  zkSecret: string
): Promise<ZKPassProof> {
  try {
    const snarkjs = await import("snarkjs");
    const result = await (snarkjs as any).groth16.fullProve(
      { uid: await normalizeUidToField(uid), nonce, privateKey: zkSecret },
      "/zkp/passwordless.wasm",
      "/zkp/passwordless_final.zkey"
    );
    return formatProof(result);
  } catch (error) {
    throw new Error(error instanceof Error
      ? `ZKPass proof generation failed: ${error.message}`
      : "ZKPass proof generation failed");
  }
}
