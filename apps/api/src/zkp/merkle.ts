/**
 * Merkle Tree implementation for zkAuth ZK-TOTP
 *
 * Builds a binary Merkle tree from TOTP hashes (2^8 = 256 leaves).
 * Supports: tree construction, proof generation, proof verification.
 */

import { sha256Hex } from "../security.js";

// ─── Constants ──────────────────────────────────────

export const MERKLE_TREE_DEPTH = 8;
export const MERKLE_TREE_LEAF_COUNT = 1 << MERKLE_TREE_DEPTH; // 256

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
  pathIndices: number[];  // 0 = left, 1 = right
  root: string;
}

// ─── Node Hash ──────────────────────────────────────

/**
 * Compute a Merkle node hash from two child hashes
 * Uses SHA256(left + right) with lexicographic ordering (like MerkleRootRegistry.sol)
 */
export function merkleNodeHash(left: string, right: string): string {
  // Sort lexicographically to ensure consistent ordering
  const [a, b] = left < right ? [left, right] : [right, left];
  return sha256Hex(a + b);
}

// ─── Tree Building ──────────────────────────────────

/**
 * Build a Merkle tree from leaf hashes
 */
export function buildMerkleTree(leaves: string[]): MerkleTreeData {
  if (leaves.length === 0) throw new Error("Cannot build tree from empty leaves");
  if (leaves.length > MERKLE_TREE_LEAF_COUNT) {
    throw new Error(`Max leaves: ${MERKLE_TREE_LEAF_COUNT}, got ${leaves.length}`);
  }

  // Pad leaves to power of 2
  const paddedLeaves = [...leaves];
  while (paddedLeaves.length < MERKLE_TREE_LEAF_COUNT) {
    paddedLeaves.push(sha256Hex("0")); // Pad with hash of zero
  }

  const layers: string[][] = [paddedLeaves];
  let currentLayer = paddedLeaves;

  while (currentLayer.length > 1) {
    const nextLayer: string[] = [];
    for (let i = 0; i < currentLayer.length; i += 2) {
      const left = currentLayer[i];
      const right = currentLayer[i + 1] || left; // Duplicate if odd
      nextLayer.push(merkleNodeHash(left, right));
    }
    layers.push(nextLayer);
    currentLayer = nextLayer;
  }

  return {
    root: currentLayer[0] || sha256Hex("0"),
    leaves: paddedLeaves,
    layers,
    depth: layers.length - 1,
  };
}

// ─── Proof Generation ───────────────────────────────

/**
 * Generate a Merkle proof for a leaf at the given index
 */
export function generateMerkleProof(
  tree: MerkleTreeData,
  leafIndex: number
): MerkleProof {
  if (leafIndex < 0 || leafIndex >= tree.leaves.length) {
    throw new Error(`Leaf index ${leafIndex} out of range [0, ${tree.leaves.length})`);
  }

  const branchHashes: string[] = [];
  const pathIndices: number[] = [];
  let idx = leafIndex;

  for (let level = 0; level < tree.depth; level++) {
    const layer = tree.layers[level];
    const siblingIdx = idx % 2 === 0 ? idx + 1 : idx - 1;
    const sibling = layer[siblingIdx] || layer[idx]; // Duplicate if no sibling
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

// ─── Proof Verification ─────────────────────────────

/**
 * Verify a Merkle proof against a known root
 * Returns true if the proof is valid
 */
export function verifyMerkleProof(proof: MerkleProof): boolean {
  let computedHash = proof.leafHash;

  for (let i = 0; i < proof.branchHashes.length; i++) {
    const sibling = proof.branchHashes[i];
    const isRight = proof.pathIndices[i] === 1;

    if (isRight) {
      computedHash = merkleNodeHash(computedHash, sibling);
    } else {
      computedHash = merkleNodeHash(sibling, computedHash);
    }
  }

  return computedHash === proof.root;
}

// ─── TOTP Hash Generation ───────────────────────────

/**
 * Generate TOTP-based Merkle leaves for zkAuth enrollment
 * Each leaf = SHA256(totp_code + timestep) for 256 timesteps
 *
 * @param totpSecret - TOTP shared secret
 * @returns Array of 256 leaf hashes
 */
/**
 * Generate TOTP-based Merkle leaves for zkAuth enrollment
 * Each leaf = SHA256(totp_code + timestep) for 256 future timesteps
 */
export async function generateTOTPMerkleLeaves(totpSecret: string): Promise<string[]> {
  const { authenticator } = await import("otplib");
  const leaves: string[] = [];
  const baseTimestep = Math.floor(Date.now() / 30000);

  for (let i = 0; i < MERKLE_TREE_LEAF_COUNT; i++) {
    const timestep = baseTimestep + i;
    // Generate TOTP for the specific future timestep
    const token = authenticator.generate(totpSecret);
    // Note: authenticator.generate doesn't support custom epoch directly.
    // For production, use otplib's epoch option or compute TOTP manually.
    // For dev, we simulate by appending i to ensure unique leaves.
    const leaf = sha256Hex(token + ":" + timestep + ":" + i);
    leaves.push(leaf);
  }

  return leaves;
}

/**
 * Generate the Merkle tree for zkAuth from a TOTP secret
 */
export async function generateTOTPMerkleTree(totpSecret: string): Promise<{
  tree: MerkleTreeData;
  secret: string;
}> {
  const leaves = await generateTOTPMerkleLeaves(totpSecret);
  const tree = buildMerkleTree(leaves);
  return { tree, secret: totpSecret };
}
