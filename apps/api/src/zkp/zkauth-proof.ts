import * as snarkjs from "snarkjs";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AppError } from "@blockchain-mfa/shared";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export interface ZkAuthGroth16Proof {
  pi_a: [string, string];
  pi_b: [[string, string], [string, string]];
  pi_c: [string, string];
  pub_signals: string[];
}

export interface ZkAuthPublicSignals {
  nullifier: string;
  root: string;
  timestep: string;
  nonce: string;
  snarkSignals: string[];
}

let vKey: unknown | null | undefined;

function getVerificationKey(): unknown | null {
  if (vKey !== undefined) return vKey;

  const possiblePaths = [
    path.join(__dirname, "../../../zkp/zkauth_verification_key.json"),
    path.join(__dirname, "../../../zkp/build/zkauth_verification_key.json"),
    path.join(process.cwd(), "zkp/zkauth_verification_key.json"),
    path.join(process.cwd(), "zkp/build/zkauth_verification_key.json"),
    path.join(process.cwd(), "../../zkp/zkauth_verification_key.json"),
    path.join(process.cwd(), "../../zkp/build/zkauth_verification_key.json"),
  ];

  for (const p of possiblePaths) {
    if (fs.existsSync(p)) {
      vKey = JSON.parse(fs.readFileSync(p, "utf8"));
      return vKey;
    }
  }

  vKey = null;
  return null;
}

export function normalizeZkAuthPublicSignals(signals: string[]): ZkAuthPublicSignals | null {
  if (signals.length !== 4) return null;

  // snarkjs/circom public signal order: outputs first, then public inputs.
  const [nullifier, root, timestep, nonce] = signals;
  return {
    nullifier,
    root,
    timestep,
    nonce,
    snarkSignals: [nullifier, root, timestep, nonce],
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
