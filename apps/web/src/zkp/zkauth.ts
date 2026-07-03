/**
 * zkAuth browser-side service.
 * Generates TOTP Merkle trees and proofs in the browser using REAL RFC 6238 TOTP
 * (so Google Authenticator produces matching codes) and real SHA-256.
 */

import { sha256Hex, keccak256ConcatHex } from "../crypto";
import { generateTotp, currentTimestep } from "../crypto/totp";
import type { ZkAuthTreeResponse } from "@blockchain-mfa/shared";

// ─── Constants ──────────────────────────────────────

const MERKLE_TREE_DEPTH = 8;
const MERKLE_TREE_LEAF_COUNT = 1 << MERKLE_TREE_DEPTH; // 256
const ZKAUTH_TREE_KEY = "zkauth:tree";
const ZKAUTH_ROOT_KEY = "zkauth:root";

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

interface StoredZkAuthTree {
  root: string;
  depth: number;
  leaves: string[];
  layers: string[][];
  secret: string;
  baseStep?: number;
}

export function getStoredZkAuthTree(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem(ZKAUTH_TREE_KEY);
}

export function getStoredZkAuthRoot(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem(ZKAUTH_ROOT_KEY);
}

export function storeZkAuthTree(treeJson: string, merkleRoot: string) {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(ZKAUTH_TREE_KEY, treeJson);
  window.localStorage.setItem(ZKAUTH_ROOT_KEY, merkleRoot);
}

export function clearStoredZkAuthTree() {
  if (typeof window === "undefined") return;
  window.localStorage.removeItem(ZKAUTH_TREE_KEY);
  window.localStorage.removeItem(ZKAUTH_ROOT_KEY);
}

export function hasStoredZkAuthTree(): boolean {
  return Boolean(getStoredZkAuthTree());
}

export async function syncZkAuthTreeFromServer(
  fetchTree: () => Promise<ZkAuthTreeResponse>
) {
  const tree = await fetchTree();
  storeZkAuthTree(tree.treeJson, tree.merkleRoot);
  return tree;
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
    baseStep,
  };

  return {
    totpSecret,
    otpauthUri,
    merkleRoot: tree.root,
    treeJson: JSON.stringify(treeForStorage),
  };
}

async function buildZkAuthTreeFromSecret(secret: string, baseStep = currentTimestep()) {
  const leaves: string[] = [];
  for (let i = 0; i < MERKLE_TREE_LEAF_COUNT; i++) {
    const timestep = baseStep + i;
    const code = await generateTotp(secret, timestep);
    leaves.push(await sha256Hex(code + ":" + timestep));
  }

  const tree = await buildMerkleTree(leaves);
  const treeForStorage: StoredZkAuthTree = {
    root: tree.root,
    depth: tree.depth,
    leaves: tree.leaves,
    layers: tree.layers,
    secret,
    baseStep,
  };

  return {
    merkleRoot: tree.root,
    treeJson: JSON.stringify(treeForStorage),
  };
}

export async function rotateZkAuthTree(treeJson: string) {
  const tree = JSON.parse(treeJson) as StoredZkAuthTree;
  if (!tree.secret) {
    throw new Error("Missing zkAuth secret");
  }
  return buildZkAuthTreeFromSecret(tree.secret);
}

export function isZkAuthTreeStale(treeJson: string): boolean {
  try {
    const tree = JSON.parse(treeJson) as StoredZkAuthTree;
    if (!tree.baseStep) return false;
    return currentTimestep() > tree.baseStep + MERKLE_TREE_LEAF_COUNT - 3;
  } catch {
    return false;
  }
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
