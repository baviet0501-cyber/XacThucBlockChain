/**
 * zkAuth backend service
 * Handles zkAuth enrollment, challenge creation, and Merkle proof verification
 */

import { randomToken, sha256Hex, createTotpSecret } from "../security.js";
import {
  buildMerkleTree,
  verifyMerkleProof,
  generateTOTPMerkleLeaves,
  type MerkleTreeData,
  type MerkleProof,
} from "./merkle.js";

// ─── Enrollment ─────────────────────────────────────

export interface ZkAuthEnrollmentData {
  totpSecret: string;
  merkleTree: MerkleTreeData;
  merkleRoot: string;
}

/**
 * Create a zkAuth enrollment: generate TOTP secret + build Merkle tree
 */
export async function createZkAuthEnrollment(): Promise<ZkAuthEnrollmentData> {
  const totpSecret = createTotpSecret();
  const leaves = await generateTOTPMerkleLeaves(totpSecret);
  const merkleTree = buildMerkleTree(leaves);

  return {
    totpSecret,
    merkleTree,
    merkleRoot: merkleTree.root,
  };
}

// ─── Challenge / Nonce ──────────────────────────────

/**
 * Generate a challenge nonce for zkAuth
 * Returns the current timestep and a random nonce
 */
export function createZkAuthChallenge(): { nonce: string; timestep: number } {
  const nonce = BigInt("0x" + randomToken(16)).toString();
  const timestep = Math.floor(Date.now() / 30000);
  return { nonce, timestep };
}

// ─── Proof Verification ────────────────────────

/**
 * Verify a zkAuth Merkle proof off-chain
 *
 * @param proof - The Merkle proof (leafHash, branchHashes, path)
 * @param expectedRoot - The registered Merkle root
 * @param code - TOTP code entered by user
 * @param timestep - Current timestep
 * @returns Whether the proof is valid
 */
export function verifyZkAuthProof(
  proof: MerkleProof,
  expectedRoot: string,
  code: string,
  timestep: number
): boolean {
  // Verify leaf hash consistency
  const expectedLeaf = sha256Hex(code + ":" + timestep);
  if (proof.leafHash !== expectedLeaf) {
    return false;
  }

  // Verify the Merkle proof
  return verifyMerkleProof(proof);
}

// ─── Stub for Development ───────────────────────────

/**
 * Generate a stub Merkle proof for development
 */
export function generateStubMerkleProof(
  code: string,
  timestep: number,
  tree: MerkleTreeData
): MerkleProof {
  // Find the matching leaf
  const expectedLeaf = sha256Hex(code + ":" + timestep);
  const leafIndex = tree.leaves.findIndex((leaf) => leaf === expectedLeaf);

  if (leafIndex === -1) {
    // Fallback: use first leaf
    return {
      leafHash: expectedLeaf,
      branchHashes: ["0"],
      pathIndices: [0],
      root: tree.root,
    };
  }

  // Generate real proof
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
    leafHash: expectedLeaf,
    branchHashes,
    pathIndices,
    root: tree.root,
  };
}
