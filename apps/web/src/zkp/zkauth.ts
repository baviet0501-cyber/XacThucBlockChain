/**
 * zkAuth browser-side service.
 * Generates TOTP Merkle trees and proofs in the browser using REAL RFC 6238 TOTP
 * (so Google Authenticator produces matching codes) and real SHA-256.
 */

import { sha256Hex, keccak256ConcatHex } from "../crypto";
import { generateTotp, currentTimestep } from "../crypto/totp";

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
  totpSecret: string;        // base32, for the authenticator app
  otpauthUri: string;        // otpauth:// URI to display/scan
  merkleRoot: string;
  treeJson: string;          // full tree for localStorage (login proofs)
}

// ─── Node Hash (keccak256, on-chain compatible) ─────

function merkleNodeHash(left: string, right: string): string {
  // Sort lexicographically to mirror Solidity's runtime `<` comparison of the
  // two children. Hash the 64 raw bytes (two bytes32) via keccak256.
  const [a, b] = left < right ? [left, right] : [right, left];
  return keccak256ConcatHex(a, b);
}

// ─── Tree Building ──────────────────────────────────

export async function buildMerkleTree(leaves: string[]): Promise<MerkleTreeData> {
  if (leaves.length === 0) throw new Error("Empty leaves");

  const paddedLeaves = [...leaves];
  while (paddedLeaves.length < MERKLE_TREE_LEAF_COUNT) {
    paddedLeaves.push(await sha256Hex("0"));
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
    root: currentLayer[0] || (await sha256Hex("0")),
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

// ─── zkAuth Enrollment ──────────────────────────────

/**
 * Generate a base32 TOTP secret + build a Merkle tree over the next 256 TOTP
 * codes. Each leaf = SHA256(totpCode + ":" + timestep) — matches the server's
 * verifyZkAuthProof leaf formula.
 */
export async function createZkAuthEnrollment(): Promise<ZkAuthEnrollmentResult> {
  // Random 20-byte secret, base32-encoded (RFC 4648). 20 bytes → 32 base32 chars.
  const secretBytes = crypto.getRandomValues(new Uint8Array(20));
  const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let totpSecret = "";
  let bits = 0;
  let value = 0;
  for (const b of secretBytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      totpSecret += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    totpSecret += BASE32[(value << (5 - bits)) & 31];
  }

  const otpauthUri = buildOtpauthUri(totpSecret);

  // Build leaves over the next 256 timesteps using REAL TOTP for each timestep.
  const baseStep = currentTimestep();
  const leaves: string[] = [];
  for (let i = 0; i < MERKLE_TREE_LEAF_COUNT; i++) {
    const timestep = baseStep + i;
    const code = await generateTotp(totpSecret, timestep);
    leaves.push(await sha256Hex(code + ":" + timestep));
  }

  const tree = await buildMerkleTree(leaves);

  const treeForStorage = {
    root: tree.root,
    depth: tree.depth,
    leaves: tree.leaves,
    layers: tree.layers,
    secret: totpSecret,
  };

  return {
    totpSecret,
    otpauthUri,
    merkleRoot: tree.root,
    treeJson: JSON.stringify(treeForStorage),
  };
}

// ─── Proof Generation (Login) ───────────────────────

/**
 * Generate a Merkle proof for the current TOTP code.
 *
 * @param treeJson - serialized Merkle tree from enrollment (localStorage)
 * @param code - current 6-digit TOTP code from the authenticator app
 * @returns Merkle proof, or null if the code isn't found in the tree (expired)
 */
export async function generateMerkleProofFromTree(
  treeJson: string,
  code: string
): Promise<MerkleProof | null> {
  try {
    const tree: MerkleTreeData & { secret: string } = JSON.parse(treeJson);
    if (!tree.leaves || !tree.layers || !tree.depth) return null;

    const step = currentTimestep();
    // Allow ±1 step clock drift.
    for (const ts of [step, step - 1, step + 1]) {
      const leafHash = await sha256Hex(code + ":" + ts);
      const leafIndex = tree.leaves.indexOf(leafHash);
      if (leafIndex !== -1) {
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
      }
    }
    return null;
  } catch {
    return null;
  }
}
