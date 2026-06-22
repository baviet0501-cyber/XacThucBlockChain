/**
 * Merkle Tree implementation for zkAuth ZK-TOTP
 *
 * Builds a binary Merkle tree from TOTP hashes (2^8 = 256 leaves).
 * Supports: tree construction, proof generation, proof verification.
 *
 * IMPORTANT: node hashing uses keccak256 (NOT SHA-256) to match the on-chain
 * verifier `MerkleRootRegistry.sol`, which recomputes the root via
 * `keccak256(abi.encodePacked(bytes32, bytes32))`. The off-chain input to
 * keccak256 must therefore be the concatenation of the two children's raw
 * 32-byte values, not a hex-string concatenation. Leaf hashing (the TOTP-code
 * hash input by the user) is independent and intentionally still SHA-256 to
 * keep compatibility with the existing UI/verifier leaf formula
 * (`sha256(code + ":" + timestep)`).
 */

import { sha256Hex } from "../security.js";
import { keccak256, toBytes } from "viem";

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

// ─── Node Hash (keccak256, on-chain compatible) ─────

/**
 * Hash two child hashes into a parent node using keccak256, exactly matching
 * `MerkleRootRegistry.sol`'s `keccak256(abi.encodePacked(bytes32, bytes32))`.
 *
 * Inputs are hex strings WITHOUT a 0x prefix (the format produced by
 * sha256Hex / leaf hashing in this codebase). They are decoded to 32 raw
 * bytes each, concatenated into a 64-byte buffer, and hashed. The returned
 * hex also omits the 0x prefix to stay consistent with surrounding code.
 *
 * Solidity sorts the two children at runtime via a `<` comparison; here we
 * mirror that by lexicographic ordering of the hex strings (which equals the
 * ordering of their byte values for fixed-length lowercase hex).
 */
export function merkleNodeHash(left: string, right: string): string {
  const [a, b] = left < right ? [left, right] : [right, left];
  const aBytes = toBytes("0x" + a);
  const bBytes = toBytes("0x" + b);
  const combined = new Uint8Array(aBytes.length + bBytes.length);
  combined.set(aBytes, 0);
  combined.set(bBytes, aBytes.length);
  return keccak256(combined).slice(2); // strip 0x to match surrounding hex format
}

// ─── Tree Building ──────────────────────────────────

/**
 * Build a Merkle tree from leaf hashes
 */
export function buildMerkleTree(leaves: string[]): MerkleTreeData {
  if (leaves.length === 0) throw new Error("Cannot build tree from empty leaves");
  if (leaves.length > MERKLE_TREE_LEAF_COUNT) {
    throw new Error(`Max leaves: ${MERKLE_TREE_LEAF_COUNT}, got: ${leaves.length}`);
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

// NOTE: server-side zkAuth enrollment (`generateTOTPMerkleLeaves` /
// `generateTOTPMerkleTree`) was removed because it produced a tree whose leaf
// formula (`sha256(code + ":" + timestep + ":" + i)`) did not match the
// client/verifier formula (`sha256(code + ":" + timestep)`), and
// `otplib.generate()` cannot produce tokens for future timesteps. The client
// (`apps/web/src/zkp/zkauth.ts`) builds the tree correctly instead.
