/**
 * zkAuth browser-side service.
 * Generates TOTP Merkle trees and Groth16 proofs in the browser. The TOTP
 * secret never leaves browser memory in plaintext; v2 enrollment stores it
 * only inside the MetaMask-encrypted credential envelope for future epochs.
 */

import { buildPoseidon } from "@zkauth/poseidon";
import { ZK_TOTP_SKEW_STEPS } from "@blockchain-mfa/shared";
import { generateTotp } from "../crypto/totp";
import { currentServerTimestep } from "../lib/serverClock";

// ─── Constants ──────────────────────────────────────

export const MERKLE_TREE_DEPTH = 8;
export const MERKLE_TREE_LEAF_COUNT = 1 << MERKLE_TREE_DEPTH; // 256
const BASE32_SECRET_PATTERN = /^[A-Z2-7]{32}$/;

// ─── Types ──────────────────────────────────────────

export interface MerkleTreeData {
  root: string;
  leaves: string[];
  layers: string[][];
  depth: number;
}

export interface MerkleProof {
  leafHash: string;
  branchHashes: string[];
  pathIndices: number[];
  root: string;
}

export interface ZkAuthProofData {
  pi_a: [string, string];
  pi_b: [[string, string], [string, string]];
  pi_c: [string, string];
  pub_signals: string[];
}

export interface ZkAuthEnrollmentResult {
  otpauthUri: string;        // otpauth:// URI to display/scan
  totpSecret: string;        // kept only inside the wallet-encrypted v2 payload
  merkleRoot: string;
  baseStep: number;
  epoch: number;
  treeJson: string;          // full Poseidon tree for the MetaMask-encrypted bundle
}

export interface ZkAuthEpochResult {
  merkleRoot: string;
  baseStep: number;
  epoch: number;
  treeJson: string;
}

export interface ZkAuthChallengeData {
  timestep: number;
  merkleRoot: string;
  nonce: string;
}

export interface ZkAuthProofResult {
  proof: ZkAuthProofData;
  timestep: number;
}

interface StoredZkAuthTree extends MerkleTreeData {
  baseStep?: number;
}


// ─── Poseidon Hashing ───────────────────────────────

let poseidonPromise: ReturnType<typeof buildPoseidon> | null = null;

async function getPoseidon() {
  poseidonPromise ??= buildPoseidon();
  return poseidonPromise;
}

async function poseidonHash(values: Array<string | number | bigint>): Promise<string> {
  const poseidon = await getPoseidon();
  const result = poseidon(values.map((value) => BigInt(value)));
  return poseidon.F.toObject(result).toString();
}

// ─── Tree Building ──────────────────────────────────

export async function buildMerkleTree(leaves: string[]): Promise<MerkleTreeData> {
  if (leaves.length === 0) throw new Error("Empty leaves");
  if (leaves.length > MERKLE_TREE_LEAF_COUNT) {
    throw new Error(`Max leaves: ${MERKLE_TREE_LEAF_COUNT}`);
  }

  const paddedLeaves = [...leaves];
  while (paddedLeaves.length < MERKLE_TREE_LEAF_COUNT) {
    paddedLeaves.push(await poseidonHash([0, 0]));
  }

  const layers: string[][] = [paddedLeaves];
  let currentLayer = paddedLeaves;

  while (currentLayer.length > 1) {
    const nextLayer: string[] = [];
    for (let i = 0; i < currentLayer.length; i += 2) {
      const left = currentLayer[i];
      const right = currentLayer[i + 1] || left;
      nextLayer.push(await poseidonHash([left, right]));
    }
    layers.push(nextLayer);
    currentLayer = nextLayer;
  }

  return {
    root: currentLayer[0] || (await poseidonHash([0, 0])),
    leaves: paddedLeaves,
    layers,
    depth: layers.length - 1,
  };
}

// ─── otpauth URI ────────────────────────────────────

function buildOtpauthUri(secret: string): string {
  const issuer = "BlockMFA";
  const label = encodeURIComponent(`${issuer}:zkAuth`);
  return `otpauth://totp/${label}?secret=${secret}&issuer=${issuer}&digits=6&period=30`;
}

export async function createQrDataUrl(text: string): Promise<string> {
  const qrModule = await import("qrcode");
  return qrModule.default.toDataURL(text);
}

function createBase32Secret(): string {
  const secretBytes = crypto.getRandomValues(new Uint8Array(20));
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let secret = "";
  let bits = 0;
  let value = 0;

  for (const b of secretBytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      secret += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) secret += alphabet[(value << (5 - bits)) & 31];
  return secret;
}

// ─── zkAuth Enrollment ──────────────────────────────

/** Build a Poseidon tree over 256 RFC 6238 TOTP codes for one epoch. */
export async function createZkAuthEpoch(
  totpSecret: string,
  baseStep: number,
  epoch: number
): Promise<ZkAuthEpochResult> {
  if (!BASE32_SECRET_PATTERN.test(totpSecret)) throw new Error("Invalid zkAuth TOTP secret");
  if (!Number.isSafeInteger(baseStep) || baseStep < 0) throw new Error("Invalid zkAuth base step");
  if (!Number.isSafeInteger(epoch) || epoch < 0) throw new Error("Invalid zkAuth epoch");

  const leaves: string[] = [];
  for (let i = 0; i < MERKLE_TREE_LEAF_COUNT; i++) {
    const timestep = baseStep + i;
    const code = await generateTotp(totpSecret, timestep);
    leaves.push(await poseidonHash([code, timestep]));
  }

  const tree = await buildMerkleTree(leaves);
  const treeForStorage: StoredZkAuthTree = {
    root: tree.root,
    depth: tree.depth,
    leaves: tree.leaves,
    layers: tree.layers,
    baseStep,
  };

  return {
    merkleRoot: tree.root,
    baseStep,
    epoch,
    treeJson: JSON.stringify(treeForStorage),
  };
}

/** Create a new secret and the first rotatable zkAuth epoch. */
export async function createZkAuthEnrollment(): Promise<ZkAuthEnrollmentResult> {
  const totpSecret = createBase32Secret();
  // Anchored to the API's clock: the enroll route validates baseStep against
  // its own time, so a skewed device clock must not pick the epoch's origin.
  const epoch = await createZkAuthEpoch(totpSecret, currentServerTimestep(), 0);
  return {
    ...epoch,
    totpSecret,
    otpauthUri: buildOtpauthUri(totpSecret),
  };
}

// ─── Proof Generation (Login) ───────────────────────

function merkleProofFor(tree: StoredZkAuthTree, leafIndex: number): MerkleProof {
  const branchHashes: string[] = [];
  const pathIndices: number[] = [];
  let idx = leafIndex;

  for (let level = 0; level < tree.depth; level++) {
    const layer = tree.layers[level];
    const siblingIdx = idx % 2 === 0 ? idx + 1 : idx - 1;
    const sibling = layer[siblingIdx] || layer[idx];
    branchHashes.push(sibling);
    pathIndices.push(idx % 2);
    idx = Math.floor(idx / 2);
  }

  return {
    leafHash: tree.leaves[leafIndex],
    branchHashes,
    pathIndices,
    root: tree.root,
  };
}

function toProofData(proof: any, publicSignals: string[]): ZkAuthProofData {
  return {
    pi_a: [proof.pi_a[0] as string, proof.pi_a[1] as string],
    pi_b: [
      [proof.pi_b[0][0] as string, proof.pi_b[0][1] as string],
      [proof.pi_b[1][0] as string, proof.pi_b[1][1] as string],
    ],
    pi_c: [proof.pi_c[0] as string, proof.pi_c[1] as string],
    // snarkjs/circom order: [proofBinding (circuit signal `nullifier`), root, timestep, nonce]
    pub_signals: publicSignals.map(String),
  };
}

/**
 * Prove that `code` is the leaf of `treeJson` at one of `steps`, bound to the
 * server-issued nonce. Returns null when no candidate step matches a leaf.
 */
export async function proveZkAuthLeaf(
  treeJson: string,
  code: string,
  challenge: { merkleRoot: string; nonce: string; steps: number[] }
): Promise<ZkAuthProofResult | null> {
  if (!/^\d{6}$/.test(code)) return null;

  const tree = JSON.parse(treeJson) as StoredZkAuthTree;
  if (!tree.leaves || !tree.layers || tree.depth !== MERKLE_TREE_DEPTH) return null;
  if (tree.root !== challenge.merkleRoot) return null;

  for (const timestep of challenge.steps) {
    const leafHash = await poseidonHash([code, timestep]);
    const leafIndex = tree.leaves.indexOf(leafHash);
    if (leafIndex === -1) continue;

    const merkleProof = merkleProofFor(tree, leafIndex);
    const snarkjs = await import("snarkjs");
    const { proof, publicSignals } = await (snarkjs as any).groth16.fullProve(
      {
        root: tree.root,
        timestep,
        nonce: challenge.nonce,
        code: BigInt(code).toString(),
        pathElements: merkleProof.branchHashes,
        pathIndices: merkleProof.pathIndices,
      },
      "/zkp/zkauth.wasm",
      "/zkp/zkauth_final.zkey"
    );

    return {
      proof: toProofData(proof, publicSignals as string[]),
      timestep,
    };
  }

  return null;
}

/**
 * Open one server-named leaf of an epoch whose codes are no longer current,
 * deriving that leaf's code from the stored TOTP secret. This is what proves the
 * caller holds the enrolled epoch when rotating an already-expired tree.
 */
export async function proveZkAuthSampledLeaf(
  treeJson: string,
  totpSecret: string,
  step: number,
  merkleRoot: string,
  nonce: string
): Promise<ZkAuthProofResult | null> {
  const code = await generateTotp(totpSecret, step);
  return proveZkAuthLeaf(treeJson, code, { merkleRoot, nonce, steps: [step] });
}

/**
 * Generate a real Groth16 zkAuth proof for the user-entered TOTP code.
 * Returns null if local tree is missing the challenged timestep/code leaf.
 */
export async function generateZkAuthProofFromTree(
  treeJson: string,
  code: string,
  challenge: ZkAuthChallengeData
): Promise<ZkAuthProofResult | null> {
  const steps = [challenge.timestep];
  for (let offset = 1; offset <= ZK_TOTP_SKEW_STEPS; offset++) {
    steps.push(challenge.timestep - offset, challenge.timestep + offset);
  }
  return proveZkAuthLeaf(treeJson, code, {
    merkleRoot: challenge.merkleRoot,
    nonce: challenge.nonce,
    steps,
  });
}
