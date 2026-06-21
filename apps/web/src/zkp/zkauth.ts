/**
 * zkAuth browser-side service
 * Generates TOTP Merkle trees and proofs in the browser
 */

import { sha256Hex } from "../crypto";

// ─── Constants ──────────────────────────────────────

const MERKLE_TREE_DEPTH = 8;
const MERKLE_TREE_LEAF_COUNT = 1 << MERKLE_TREE_DEPTH; // 256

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

export interface ZkAuthEnrollmentResult {
  totpSecret: string;
  merkleRoot: string;
  treeJson: string;  // JSON string of full tree for storage
}

// ─── Node Hash ──────────────────────────────────────

function merkleNodeHash(left: string, right: string): string {
  const [a, b] = left < right ? [left, right] : [right, left];
  return sha256Hex(a + b);
}

// ─── Tree Building ──────────────────────────────────

export function buildMerkleTree(leaves: string[]): MerkleTreeData {
  if (leaves.length === 0) throw new Error("Empty leaves");

  const paddedLeaves = [...leaves];
  while (paddedLeaves.length < MERKLE_TREE_LEAF_COUNT) {
    paddedLeaves.push(sha256Hex("0"));
  }

  const layers: string[][] = [paddedLeaves];
  let currentLayer = paddedLeaves;

  while (currentLayer.length > 1) {
    const nextLayer: string[] = [];
    for (let i = 0; i < currentLayer.length; i += 2) {
      const left = currentLayer[i];
      const right = currentLayer[i + 1] || left;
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

// ─── zkAuth Enrollment ──────────────────────────────

/**
 * Generate a TOTP secret and build Merkle tree for zkAuth enrollment
 */
export function createZkAuthEnrollment(): ZkAuthEnrollmentResult {
  // Generate random TOTP secret (16 bytes hex)
  const totpSecret = Array.from({ length: 16 }, () =>
    Math.floor(Math.random() * 256).toString(16).padStart(2, "0")
  ).join("").toUpperCase();

  // Build Merkle tree from TOTP simulations
  const leaves: string[] = [];
  const currentTimestep = Math.floor(Date.now() / 30000);

  for (let i = 0; i < MERKLE_TREE_LEAF_COUNT; i++) {
    const timestep = currentTimestep + i;
    // Simulate TOTP: SHA256(secret + timestep)
    const totpCode = sha256Hex(totpSecret + ":" + timestep).slice(0, 6);
    const leaf = sha256Hex(totpCode + ":" + timestep);
    leaves.push(leaf);
  }

  const tree = buildMerkleTree(leaves);

  // Serialize tree for storage
  const treeForStorage = {
    root: tree.root,
    depth: tree.depth,
    leaves: tree.leaves,
    layers: tree.layers,
    secret: totpSecret,
  };

  return {
    totpSecret,
    merkleRoot: tree.root,
    treeJson: JSON.stringify(treeForStorage),
  };
}

// ─── Proof Generation (Login) ───────────────────────

/**
 * Generate a Merkle proof for the current TOTP code
 *
 * @param treeJson - The serialized Merkle tree from enrollment
 * @param code - Current TOTP code from authenticator app
 * @returns Merkle proof or null if code not found in tree
 */
export function generateMerkleProofFromTree(
  treeJson: string,
  code: string
): MerkleProof | null {
  try {
    const tree: MerkleTreeData & { secret: string } = JSON.parse(treeJson);

    if (!tree.leaves || !tree.layers || !tree.depth) {
      return null;
    }

    const currentTimestep = Math.floor(Date.now() / 30000);
    const leafHash = sha256Hex(code + ":" + currentTimestep);

    // Also check one timestep before (to account for clock drift)
    const leafHashPrev = sha256Hex(code + ":" + (currentTimestep - 1));

    let leafIndex = tree.leaves.indexOf(leafHash);
    if (leafIndex === -1) {
      leafIndex = tree.leaves.indexOf(leafHashPrev);
      if (leafIndex === -1) return null;
    }

    // Build proof
    const branchHashes: string[] = [];
    const pathIndices: number[] = [];
    let idx = leafIndex;

    for (let level = 0; level < tree.depth && level < tree.layers.length; level++) {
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
  } catch {
    return null;
  }
}
