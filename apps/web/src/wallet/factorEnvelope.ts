import nacl from "tweetnacl";
import type { EncryptedFactorEnvelope } from "@blockchain-mfa/shared";
import type { Eip1193Provider } from "./metamask";
import { BN254_FIELD_MODULUS } from "./zkSecret";

const ENCRYPTION_SCHEME = "x25519-xsalsa20-poly1305" as const;
const ADDRESS_PATTERN = /^0x[0-9a-fA-F]{40}$/;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const DECIMAL_PATTERN = /^(0|[1-9][0-9]*)$/;
const BASE32_SECRET_PATTERN = /^[A-Z2-7]{32}$/;
const LEGACY_TREE_PREFIX = "blockmfa:zkauth-tree:";

export const MAX_TREE_JSON_BYTES = 1024 * 1024;
export const MAX_FACTOR_PLAINTEXT_BYTES = 1024 * 1024;
export const MAX_FACTOR_ENVELOPE_BYTES = 2 * 1024 * 1024;

export interface ZkPassFactorPayload {
  version: 1;
  factorType: "zk_passwordless";
  walletAddress: string;
  uid: string;
  secret: string;
  commitment: string;
}

export interface ZkAuthFactorPayloadV1 {
  version: 1;
  factorType: "zk_totp";
  walletAddress: string;
  merkleRoot: string;
  baseStep: number;
  treeJson: string;
}

export interface ZkAuthFactorPayloadV2 {
  version: 2;
  factorType: "zk_totp";
  walletAddress: string;
  merkleRoot: string;
  baseStep: number;
  /**
   * Legacy envelopes carry the serialized tree (~60 KB); new ones omit it and
   * readers rebuild it from (totpSecret, baseStep) — deterministic and ~40 ms
   * at depth 8. Both shapes stay valid.
   */
  treeJson?: string;
  totpSecret: string;
  epoch: number;
}

export type ZkAuthFactorPayload = ZkAuthFactorPayloadV1 | ZkAuthFactorPayloadV2;
export type FactorPayload = ZkPassFactorPayload | ZkAuthFactorPayload;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasExactKeys(value: Record<string, unknown>, keys: string[]): boolean {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  return actual.length === expected.length && actual.every((key, index) => key === expected[index]);
}

function bytesWithinLimit(value: string, maxBytes: number, label: string): Uint8Array {
  if (value.length > maxBytes) throw new Error(`${label} is too large`);
  const bytes = new TextEncoder().encode(value);
  if (bytes.length > maxBytes) throw new Error(`${label} is too large`);
  return bytes;
}

function normalizeAddress(value: unknown): string {
  if (typeof value !== "string" || !ADDRESS_PATTERN.test(value)) throw new Error("Invalid wallet address");
  return value.toLowerCase();
}

function isFieldDecimal(value: unknown, allowZero: boolean): value is string {
  if (typeof value !== "string" || value.length > 77 || !DECIMAL_PATTERN.test(value)) return false;
  const number = BigInt(value);
  return number < BN254_FIELD_MODULUS && (allowZero || number > 0n);
}

function isFieldArray(value: unknown, length: number): value is string[] {
  return Array.isArray(value) && value.length === length && value.every((entry) => isFieldDecimal(entry, true));
}

function validateTree(treeJson: string, expectedRoot: string, expectedBaseStep: number): void {
  bytesWithinLimit(treeJson, MAX_TREE_JSON_BYTES, "zkAuth tree");
  const tree = JSON.parse(treeJson) as unknown;
  if (
    !isRecord(tree) || !hasExactKeys(tree, ["root", "leaves", "layers", "depth", "baseStep"]) ||
    tree.depth !== 8 || tree.root !== expectedRoot || tree.baseStep !== expectedBaseStep ||
    !isFieldDecimal(tree.root, true) || !isFieldArray(tree.leaves, 256) ||
    !Array.isArray(tree.layers) || tree.layers.length !== 9
  ) {
    throw new Error("Invalid zkAuth tree payload");
  }
  for (let index = 0; index < tree.layers.length; index++) {
    if (!isFieldArray(tree.layers[index], 256 >> index)) throw new Error("Invalid zkAuth tree payload");
  }
  const firstLayer = tree.layers[0] as string[];
  const finalLayer = tree.layers[8] as string[];
  if (!tree.leaves.every((leaf, index) => leaf === firstLayer[index]) || finalLayer[0] !== tree.root) {
    throw new Error("Invalid zkAuth tree payload");
  }
}

export function validateZkPassPayload(value: unknown): ZkPassFactorPayload {
  if (
    !isRecord(value) ||
    !hasExactKeys(value, ["version", "factorType", "walletAddress", "uid", "secret", "commitment"]) ||
    value.version !== 1 || value.factorType !== "zk_passwordless" ||
    typeof value.uid !== "string" || !UUID_PATTERN.test(value.uid) ||
    !isFieldDecimal(value.secret, false) || !isFieldDecimal(value.commitment, false)
  ) {
    throw new Error("Invalid ZKPass factor payload");
  }
  normalizeAddress(value.walletAddress);
  return value as unknown as ZkPassFactorPayload;
}

export function validateZkAuthPayload(value: unknown): ZkAuthFactorPayload {
  if (!isRecord(value) || value.factorType !== "zk_totp") {
    throw new Error("Invalid zkAuth factor payload");
  }

  const hasTree = typeof value.treeJson === "string";
  const commonValid =
    isFieldDecimal(value.merkleRoot, true) &&
    typeof value.baseStep === "number" && Number.isSafeInteger(value.baseStep) && value.baseStep >= 0;
  const v1Valid =
    value.version === 1 && hasTree &&
    hasExactKeys(value, ["version", "factorType", "walletAddress", "merkleRoot", "baseStep", "treeJson"]);
  // v2 may omit the tree: the secret regenerates it deterministically. The two
  // accepted key sets stay EXACT so an extra key still rejects the payload.
  const v2Keys = hasTree
    ? ["version", "factorType", "walletAddress", "merkleRoot", "baseStep", "treeJson", "totpSecret", "epoch"]
    : ["version", "factorType", "walletAddress", "merkleRoot", "baseStep", "totpSecret", "epoch"];
  const v2Valid =
    value.version === 2 &&
    hasExactKeys(value, v2Keys) &&
    typeof value.totpSecret === "string" && BASE32_SECRET_PATTERN.test(value.totpSecret) &&
    typeof value.epoch === "number" && Number.isSafeInteger(value.epoch) && value.epoch >= 0;

  if (!commonValid || (!v1Valid && !v2Valid)) throw new Error("Invalid zkAuth factor payload");
  normalizeAddress(value.walletAddress);
  if (hasTree) {
    validateTree(value.treeJson as string, value.merkleRoot as string, value.baseStep as number);
  }
  return value as unknown as ZkAuthFactorPayload;
}

export function isRotatableZkAuthPayload(payload: ZkAuthFactorPayload): payload is ZkAuthFactorPayloadV2 {
  return payload.version === 2;
}

function validatePayload(value: unknown): FactorPayload {
  if (!isRecord(value)) throw new Error("Invalid factor payload");
  return value.factorType === "zk_passwordless" ? validateZkPassPayload(value) : validateZkAuthPayload(value);
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value: string): Uint8Array {
  try {
    const binary = atob(value);
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  } catch {
    throw new Error("Invalid MetaMask encryption public key");
  }
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = "0x";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

export async function getEncryptionPublicKey(provider: Eip1193Provider, walletAddress: string): Promise<string> {
  const address = normalizeAddress(walletAddress);
  const publicKey = await provider.request({ method: "eth_getEncryptionPublicKey", params: [address] });
  if (typeof publicKey !== "string" || base64ToBytes(publicKey).length !== nacl.box.publicKeyLength) {
    throw new Error("MetaMask returned an invalid encryption public key");
  }
  return publicKey;
}

export function encryptFactorPayload(encryptionPublicKey: string, input: FactorPayload): string {
  const payload = validatePayload(input);
  const publicKey = base64ToBytes(encryptionPublicKey);
  if (publicKey.length !== nacl.box.publicKeyLength) throw new Error("Invalid MetaMask encryption public key");
  const plaintext = bytesWithinLimit(JSON.stringify(payload), MAX_FACTOR_PLAINTEXT_BYTES, "Factor plaintext");
  const ephemeral = nacl.box.keyPair();
  const nonce = crypto.getRandomValues(new Uint8Array(nacl.box.nonceLength));
  const ciphertext = nacl.box(plaintext, nonce, publicKey, ephemeral.secretKey);
  const serialized = JSON.stringify({
    version: ENCRYPTION_SCHEME,
    nonce: bytesToBase64(nonce),
    ephemPublicKey: bytesToBase64(ephemeral.publicKey),
    ciphertext: bytesToBase64(ciphertext),
  });
  bytesWithinLimit(serialized, MAX_FACTOR_ENVELOPE_BYTES, "Encrypted factor envelope");
  return serialized;
}

async function decryptPayload(provider: Eip1193Provider, walletAddress: string, ciphertext: string): Promise<FactorPayload> {
  const address = normalizeAddress(walletAddress);
  const envelopeBytes = bytesWithinLimit(ciphertext, MAX_FACTOR_ENVELOPE_BYTES, "Encrypted factor envelope");
  const plaintext = await provider.request({
    method: "eth_decrypt",
    params: [bytesToHex(envelopeBytes), address],
  });
  if (typeof plaintext !== "string") throw new Error("MetaMask returned invalid decrypted factor data");
  const payload = validatePayload(JSON.parse(plaintext));
  if (normalizeAddress(payload.walletAddress) !== address) {
    throw new Error("Factor payload wallet does not match the decrypting account");
  }
  return payload;
}

export async function decryptZkPassEnvelope(
  provider: Eip1193Provider,
  walletAddress: string,
  ciphertext: string
): Promise<ZkPassFactorPayload> {
  const payload = await decryptPayload(provider, walletAddress, ciphertext);
  return validateZkPassPayload(payload);
}

export async function decryptZkAuthEnvelope(
  provider: Eip1193Provider,
  walletAddress: string,
  ciphertext: string
): Promise<ZkAuthFactorPayload> {
  const payload = await decryptPayload(provider, walletAddress, ciphertext);
  return validateZkAuthPayload(payload);
}

export function encryptedFactorEnvelope(ciphertext: string): EncryptedFactorEnvelope {
  return { ciphertext, scheme: ENCRYPTION_SCHEME, version: 1 };
}

export function purgeLegacyZkAuthTrees(): void {
  for (let index = localStorage.length - 1; index >= 0; index--) {
    const key = localStorage.key(index);
    if (key?.startsWith(LEGACY_TREE_PREFIX)) localStorage.removeItem(key);
  }
}
