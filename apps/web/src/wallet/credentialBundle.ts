import nacl from "tweetnacl";
import type { Eip1193Provider } from "./metamask";
import { BN254_FIELD_MODULUS } from "./zkSecret";

const ENCRYPTION_VERSION = "x25519-xsalsa20-poly1305";
const ADDRESS_PATTERN = /^0x[0-9a-fA-F]{40}$/;
const DECIMAL_PATTERN = /^(0|[1-9][0-9]*)$/;
const PUBLIC_KEY_BASE64_PATTERN = /^[A-Za-z0-9+/]{43}=$/;

export const MAX_TREE_JSON_BYTES = 1024 * 1024;
export const MAX_CREDENTIAL_PLAINTEXT_BYTES = 1024 * 1024;
export const MAX_ENCRYPTED_ENVELOPE_BYTES = 2 * 1024 * 1024;
const MAX_FIELD_DECIMAL_DIGITS = 77;

export interface CredentialBundleV1 {
  version: 1;
  walletAddress: string;
  zkPassSecret: string;
  zkAuth: {
    treeJson: string;
    root: string;
    baseStep: number;
  };
}

interface MetaMaskEncryptionEnvelope {
  version: typeof ENCRYPTION_VERSION;
  nonce: string;
  ephemPublicKey: string;
  ciphertext: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasExactKeys(value: Record<string, unknown>, keys: string[]): boolean {
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  return actual.length === expected.length && actual.every((key, index) => key === expected[index]);
}

function isFieldDecimal(value: unknown, allowZero: boolean): value is string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > MAX_FIELD_DECIMAL_DIGITS ||
    !DECIMAL_PATTERN.test(value)
  ) {
    return false;
  }
  const number = BigInt(value);
  return number < BN254_FIELD_MODULUS && (allowZero || number > 0n);
}

function invalidBundle(): never {
  throw new Error("Invalid version-1 credential bundle");
}

function utf8BytesWithinLimit(value: string, maxBytes: number, label: string): Uint8Array {
  if (value.length > maxBytes) throw new Error(`${label} is too large`);
  const bytes = new TextEncoder().encode(value);
  if (bytes.length > maxBytes) throw new Error(`${label} is too large`);
  return bytes;
}

function isFieldArray(value: unknown, length: number): value is string[] {
  return Array.isArray(value) &&
    value.length === length &&
    value.every((entry) => isFieldDecimal(entry, true));
}

function validateZkAuthTree(treeJson: string, expectedRoot: string, expectedBaseStep: number): void {
  utf8BytesWithinLimit(treeJson, MAX_TREE_JSON_BYTES, "Credential tree JSON");
  const tree = JSON.parse(treeJson) as unknown;
  if (
    !isRecord(tree) ||
    !hasExactKeys(tree, ["root", "leaves", "layers", "depth", "baseStep"]) ||
    tree.depth !== 8 ||
    tree.baseStep !== expectedBaseStep ||
    tree.root !== expectedRoot ||
    !isFieldDecimal(tree.root, true) ||
    !isFieldArray(tree.leaves, 256) ||
    !Array.isArray(tree.layers) ||
    tree.layers.length !== 9
  ) {
    return invalidBundle();
  }

  for (let index = 0; index < tree.layers.length; index++) {
    if (!isFieldArray(tree.layers[index], 256 >> index)) return invalidBundle();
  }
  const firstLayer = tree.layers[0] as string[];
  if (!tree.leaves.every((leaf, index) => leaf === firstLayer[index])) return invalidBundle();
  const finalLayer = tree.layers[8] as string[];
  if (finalLayer[0] !== tree.root) return invalidBundle();
}

export function validateCredentialBundle(value: unknown): CredentialBundleV1 {
  if (!isRecord(value) || !hasExactKeys(value, ["version", "walletAddress", "zkPassSecret", "zkAuth"])) {
    return invalidBundle();
  }
  if (
    value.version !== 1 ||
    typeof value.walletAddress !== "string" ||
    !ADDRESS_PATTERN.test(value.walletAddress) ||
    !isFieldDecimal(value.zkPassSecret, false) ||
    !isRecord(value.zkAuth) ||
    !hasExactKeys(value.zkAuth, ["treeJson", "root", "baseStep"])
  ) {
    return invalidBundle();
  }
  const zkAuth = value.zkAuth;
  if (
    typeof zkAuth.treeJson !== "string" ||
    !isFieldDecimal(zkAuth.root, true) ||
    typeof zkAuth.baseStep !== "number" ||
    !Number.isSafeInteger(zkAuth.baseStep) ||
    zkAuth.baseStep < 0
  ) {
    return invalidBundle();
  }
  try {
    validateZkAuthTree(zkAuth.treeJson, zkAuth.root, zkAuth.baseStep);
  } catch {
    return invalidBundle();
  }
  return value as unknown as CredentialBundleV1;
}

export function parseCredentialBundle(plaintext: string): CredentialBundleV1 {
  utf8BytesWithinLimit(plaintext, MAX_CREDENTIAL_PLAINTEXT_BYTES, "Credential bundle plaintext");
  try {
    return validateCredentialBundle(JSON.parse(plaintext));
  } catch {
    return invalidBundle();
  }
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value: string): Uint8Array {
  if (value.length !== 44 || !PUBLIC_KEY_BASE64_PATTERN.test(value)) {
    throw new Error("Invalid MetaMask encryption public key");
  }
  try {
    const binary = atob(value);
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    if (bytesToBase64(bytes).replace(/=+$/, "") !== value.replace(/=+$/, "")) throw new Error();
    return bytes;
  } catch {
    throw new Error("Invalid MetaMask encryption public key");
  }
}

function requireAddress(address: string): string {
  if (address.length !== 42 || !ADDRESS_PATTERN.test(address)) throw new Error("Invalid wallet address");
  return address.toLowerCase();
}

export async function getEncryptionPublicKey(
  provider: Eip1193Provider,
  walletAddress: string
): Promise<string> {
  // MetaMask-specific, deprecated RPC retained solely as a compatibility boundary.
  const address = requireAddress(walletAddress);
  const publicKey = await provider.request({ method: "eth_getEncryptionPublicKey", params: [address] });
  if (typeof publicKey !== "string" || base64ToBytes(publicKey).length !== nacl.box.publicKeyLength) {
    throw new Error("Invalid MetaMask encryption public key");
  }
  return publicKey;
}

export function encryptCredentialBundle(
  encryptionPublicKey: string,
  bundle: CredentialBundleV1
): string {
  const publicKey = base64ToBytes(encryptionPublicKey);
  if (publicKey.length !== nacl.box.publicKeyLength) throw new Error("Invalid MetaMask encryption public key");
  const plaintext = JSON.stringify(validateCredentialBundle(bundle));
  const plaintextBytes = utf8BytesWithinLimit(
    plaintext,
    MAX_CREDENTIAL_PLAINTEXT_BYTES,
    "Credential bundle plaintext"
  );
  const ephemeralKeyPair = nacl.box.keyPair();
  const nonce = crypto.getRandomValues(new Uint8Array(nacl.box.nonceLength));
  const ciphertext = nacl.box(
    plaintextBytes,
    nonce,
    publicKey,
    ephemeralKeyPair.secretKey
  );
  const envelope: MetaMaskEncryptionEnvelope = {
    version: ENCRYPTION_VERSION,
    nonce: bytesToBase64(nonce),
    ephemPublicKey: bytesToBase64(ephemeralKeyPair.publicKey),
    ciphertext: bytesToBase64(ciphertext),
  };
  const serializedEnvelope = JSON.stringify(envelope);
  utf8BytesWithinLimit(serializedEnvelope, MAX_ENCRYPTED_ENVELOPE_BYTES, "Encrypted credential envelope");
  return serializedEnvelope;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = "0x";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

export async function decryptCredentialBundle(
  provider: Eip1193Provider,
  walletAddress: string,
  encryptedBundle: string
): Promise<CredentialBundleV1> {
  // MetaMask-specific, deprecated RPC retained solely as a compatibility boundary.
  const address = requireAddress(walletAddress);
  const envelopeBytes = utf8BytesWithinLimit(
    encryptedBundle,
    MAX_ENCRYPTED_ENVELOPE_BYTES,
    "Encrypted credential envelope"
  );
  const plaintext = await provider.request({
    method: "eth_decrypt",
    params: [bytesToHex(envelopeBytes), address],
  });
  if (typeof plaintext !== "string") return invalidBundle();
  const bundle = parseCredentialBundle(plaintext);
  if (bundle.walletAddress.toLowerCase() !== address) {
    throw new Error("Credential bundle wallet does not match the decrypting account");
  }
  return bundle;
}
