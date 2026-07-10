/**
 * zkAuth browser-side service.
 * Generates TOTP Merkle trees and Groth16 proofs in the browser. The TOTP
 * secret is only used to create the Google Authenticator URI and enrollment
 * leaves; it is never returned, uploaded, or stored.
 */

import { buildPoseidon } from "@zkauth/poseidon";
import { generateTotp, currentTimestep } from "../crypto/totp";

// ─── Constants ──────────────────────────────────────

const MERKLE_TREE_DEPTH = 8;
const MERKLE_TREE_LEAF_COUNT = 1 << MERKLE_TREE_DEPTH; // 256
const ZKAUTH_TREE_KEY = "zkauth:tree";
const ZKAUTH_ROOT_KEY = "zkauth:root";
const ZKAUTH_TREE_VERSION = 1;
const ZKAUTH_TREE_KDF = "PBKDF2-SHA256";
const ZKAUTH_TREE_KDF_ITERATIONS = 310_000;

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
  merkleRoot: string;
  baseStep: number;
  treeJson: string;          // full Poseidon tree for encrypted localStorage (no secret)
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

interface StoredZkAuthTreeEnvelope {
  version: typeof ZKAUTH_TREE_VERSION;
  kdf: typeof ZKAUTH_TREE_KDF;
  salt: string;
  iv: string;
  ciphertext: string;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value: string): Uint8Array {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function parseStoredZkAuthTreeEnvelope(raw: string | null): StoredZkAuthTreeEnvelope | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<StoredZkAuthTreeEnvelope>;
    if (
      parsed.version !== ZKAUTH_TREE_VERSION ||
      parsed.kdf !== ZKAUTH_TREE_KDF ||
      typeof parsed.salt !== "string" ||
      typeof parsed.iv !== "string" ||
      typeof parsed.ciphertext !== "string"
    ) {
      return null;
    }
    return parsed as StoredZkAuthTreeEnvelope;
  } catch {
    return null;
  }
}

async function deriveZkAuthTreeKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  if (passphrase.length < 12) throw new Error("zkAuth passphrase must be at least 12 characters");
  const material = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: salt as BufferSource,
      iterations: ZKAUTH_TREE_KDF_ITERATIONS,
      hash: "SHA-256",
    },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function getStoredZkAuthTree(passphrase: string): Promise<string | null> {
  if (typeof window === "undefined") return null;
  const raw = window.localStorage.getItem(ZKAUTH_TREE_KEY);
  const envelope = parseStoredZkAuthTreeEnvelope(raw);
  if (!envelope) {
    if (raw) clearStoredZkAuthTree();
    return null;
  }

  try {
    const key = await deriveZkAuthTreeKey(passphrase, base64ToBytes(envelope.salt));
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64ToBytes(envelope.iv) as BufferSource },
      key,
      base64ToBytes(envelope.ciphertext) as BufferSource
    );
    const treeJson = new TextDecoder().decode(plaintext);
    const tree = JSON.parse(treeJson) as Partial<StoredZkAuthTree>;
    return tree.root && tree.leaves && tree.layers ? treeJson : null;
  } catch {
    return null;
  }
}

export function getStoredZkAuthRoot(): string | null {
  return null;
}

export async function storeZkAuthTree(
  treeJson: string,
  merkleRoot: string,
  passphrase: string
): Promise<void> {
  if (typeof window === "undefined") return;
  const tree = JSON.parse(treeJson) as Partial<StoredZkAuthTree>;
  if (tree.root !== merkleRoot) throw new Error("zkAuth tree root mismatch");

  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveZkAuthTreeKey(passphrase, salt);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(treeJson)
  );
  const envelope: StoredZkAuthTreeEnvelope = {
    version: ZKAUTH_TREE_VERSION,
    kdf: ZKAUTH_TREE_KDF,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
  window.localStorage.setItem(ZKAUTH_TREE_KEY, JSON.stringify(envelope));
  window.localStorage.removeItem(ZKAUTH_ROOT_KEY);
}

export function clearStoredZkAuthTree() {
  if (typeof window === "undefined") return;
  window.localStorage.removeItem(ZKAUTH_TREE_KEY);
  window.localStorage.removeItem(ZKAUTH_ROOT_KEY);
}

export function hasStoredZkAuthTree(): boolean {
  if (typeof window === "undefined") return false;
  const raw = window.localStorage.getItem(ZKAUTH_TREE_KEY);
  const hasEncryptedTree = Boolean(parseStoredZkAuthTreeEnvelope(raw));
  if (raw && !hasEncryptedTree) clearStoredZkAuthTree();
  return hasEncryptedTree;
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

/** Build a Poseidon tree over the next 256 real RFC 6238 TOTP codes. */
export async function createZkAuthEnrollment(): Promise<ZkAuthEnrollmentResult> {
  const totpSecret = createBase32Secret();
  const otpauthUri = buildOtpauthUri(totpSecret);
  const baseStep = currentTimestep();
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
    otpauthUri,
    merkleRoot: tree.root,
    baseStep,
    treeJson: JSON.stringify(treeForStorage),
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
    // snarkjs/circom order: [nullifier, root, timestep, nonce]
    pub_signals: publicSignals.map(String),
  };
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
  if (!/^\d{6}$/.test(code)) return null;

  const tree = JSON.parse(treeJson) as StoredZkAuthTree;
  if (!tree.leaves || !tree.layers || tree.depth !== MERKLE_TREE_DEPTH) return null;
  if (tree.root !== challenge.merkleRoot) return null;

  for (const timestep of [challenge.timestep, challenge.timestep - 1, challenge.timestep + 1]) {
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
