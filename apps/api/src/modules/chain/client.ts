/**
 * On-chain client for the three MFA contracts on zkSync Era Sepolia.
 *
 * Uses viem (already a workspace dependency). zkSync exposes a standard
 * JSON-RPC endpoint, so viem's EVM client works without any zkSync SDK.
 *
 * Graceful fallback: if RPC_URL / PRIVATE_KEY / contract addresses are not
 * configured, all helpers return `null`/`false` and the app keeps running in
 * "simulated" off-chain mode. Tests do not set these vars, so this is the path
 * tests take.
 */

import { createWalletClient, createPublicClient, http, formatEther, parseEther, defineChain, nonceManager } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { config } from "../../config.js";

// ─── zkSync Era Sepolia chain definition ────────────
const zkSyncSepolia = defineChain({
  id: 300,
  name: "zkSync Era Sepolia",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: {
    default: {
      http: [config.rpcUrl || "https://sepolia.era.zksync.dev"],
    },
  },
  testnet: true,
});

// ─── Minimal ABIs (only the functions we call) ──────

const COMMITMENT_REGISTRY_ABI = [
  {
    type: "function",
    name: "register",
    inputs: [
      { name: "commitment", type: "bytes32" },
      { name: "uidHash", type: "string" },
    ],
    outputs: [],
    stateMutability: "nonpayable",
  },
  {
    type: "function",
    name: "revoke",
    inputs: [{ name: "commitment", type: "bytes32" }],
    outputs: [],
    stateMutability: "nonpayable",
  },
  {
    type: "function",
    name: "verify",
    inputs: [{ name: "commitment", type: "bytes32" }],
    outputs: [{ name: "active", type: "bool" }],
    stateMutability: "view",
  },
] as const;

const MERKLE_ROOT_REGISTRY_ABI = [
  {
    type: "function",
    name: "getRoot",
    inputs: [{ name: "root", type: "bytes32" }],
    outputs: [
      { name: "user", type: "address" },
      { name: "active", type: "bool" },
      { name: "timestamp", type: "uint256" },
      { name: "chainId", type: "uint256" },
      { name: "usedCount", type: "uint256" },
    ],
    stateMutability: "view",
  },
  {
    type: "function",
    name: "setRoot",
    inputs: [{ name: "root", type: "bytes32" }],
    outputs: [],
    stateMutability: "nonpayable",
  },
  {
    type: "function",
    name: "revokeRoot",
    inputs: [{ name: "root", type: "bytes32" }],
    outputs: [],
    stateMutability: "nonpayable",
  },
  {
    type: "function",
    name: "verify",
    inputs: [
      { name: "proof", type: "bytes32[]" },
      { name: "root", type: "bytes32" },
      { name: "leaf", type: "bytes32" },
    ],
    outputs: [{ name: "isValid", type: "bool" }],
    stateMutability: "view",
  },
] as const;

const AUDIT_TRAIL_ABI = [
  {
    type: "function",
    name: "anchorEvent",
    inputs: [{ name: "eventHash", type: "bytes32" }],
    outputs: [],
    stateMutability: "nonpayable",
  },
  {
    type: "function",
    name: "verifyEvent",
    inputs: [{ name: "eventHash", type: "bytes32" }],
    outputs: [
      { name: "exists", type: "bool" },
      { name: "blockNumber", type: "uint256" },
      { name: "timestamp", type: "uint256" },
      { name: "anchorer", type: "address" },
    ],
    stateMutability: "view",
  },
] as const;

// ─── Clients (lazy) ─────────────────────────────────

let _walletClient: ReturnType<typeof createWalletClient> | null = null;
let _publicClient: ReturnType<typeof createPublicClient> | null = null;
let _account: ReturnType<typeof privateKeyToAccount> | null = null;

function isConfigured(): boolean {
  return !!(config.rpcUrl && config.privateKey);
}

export function createChainAccount(privateKey: string) {
  let pk = privateKey;
  if (!pk.startsWith("0x")) pk = "0x" + pk;
  return privateKeyToAccount(pk as `0x${string}`, { nonceManager });
}

function getAccount() {
  if (!_account) {
    _account = createChainAccount(config.privateKey!);
  }
  return _account;
}

function getWalletClient() {
  if (!_walletClient) {
    _walletClient = createWalletClient({
      account: getAccount(),
      chain: zkSyncSepolia,
      transport: http(config.rpcUrl),
    });
  }
  return _walletClient;
}

function getPublicClient() {
  if (!_publicClient) {
    _publicClient = createPublicClient({
      chain: zkSyncSepolia,
      transport: http(config.rpcUrl),
    });
  }
  return _publicClient;
}

// ─── Helpers ────────────────────────────────────────

/** Pad a hex string to bytes32. Accepts both 0x-prefixed and raw hex. */
function padBytes32(hex: string): `0x${string}` {
  let h = hex.toLowerCase();
  if (!h.startsWith("0x")) h = "0x" + h;
  // Strip prefix, pad to 64 hex chars, re-add prefix.
  const raw = h.slice(2);
  if (raw.length > 64) {
    // Truncate from the LEFT (keep low-order bytes) — only happens if the
    // hash was already >32 bytes which shouldn't occur for our use cases.
    return ("0x" + raw.slice(raw.length - 64)) as `0x${string}`;
  }
  return ("0x" + raw.padStart(64, "0")) as `0x${string}`;
}

export { padBytes32 };

// ─── Public API ─────────────────────────────────────

export const chainClient = {
  /** True when RPC + private key are configured (real on-chain mode). */
  get enabled() {
    return isConfigured();
  },

  /** Deployer account address (read-only). */
  get address() {
    return isConfigured() ? getAccount().address : null;
  },

  /** Get deployer's native ETH balance in wei (string), or null if disabled. */
  async getBalance(): Promise<bigint | null> {
    if (!isConfigured()) return null;
    try {
      return await getPublicClient().getBalance({ address: getAccount().address });
    } catch {
      return null;
    }
  },

  // ── CommitmentRegistry (ZKPass) ───────────────────
  commitmentRegistry: {
    /** Register a ZKPass commitment on-chain. Returns tx hash or null. */
    async register(args: { commitment: string; uidHash: string }): Promise<`0x${string}` | null> {
      if (!isConfigured() || !config.commitmentRegistryAddress) return null;
      const hash = await getWalletClient().writeContract({
        address: config.commitmentRegistryAddress as `0x${string}`,
        abi: COMMITMENT_REGISTRY_ABI,
        functionName: "register",
        args: [padBytes32(args.commitment), args.uidHash],
        account: getAccount(),
        chain: zkSyncSepolia,
      });
      return hash;
    },

    /** Revoke a ZKPass commitment on-chain. Returns tx hash or null. */
    async revoke(commitment: string): Promise<`0x${string}` | null> {
      if (!isConfigured() || !config.commitmentRegistryAddress) return null;
      return getWalletClient().writeContract({
        address: config.commitmentRegistryAddress as `0x${string}`,
        abi: COMMITMENT_REGISTRY_ABI,
        functionName: "revoke",
        args: [padBytes32(commitment)],
        account: getAccount(),
        chain: zkSyncSepolia,
      });
    },

    /** Read-only: is the commitment still active on-chain? */
    async verify(commitment: string): Promise<boolean | null> {
      if (!isConfigured() || !config.commitmentRegistryAddress) return null;
      try {
        const active = await getPublicClient().readContract({
          address: config.commitmentRegistryAddress as `0x${string}`,
          abi: COMMITMENT_REGISTRY_ABI,
          functionName: "verify",
          args: [padBytes32(commitment)],
        });
        return Boolean(active);
      } catch {
        return null;
      }
    },
  },

  // ── MerkleRootRegistry (zkAuth) ───────────────────
  merkleRootRegistry: {
    /** Anchor a zkAuth Merkle root on-chain. Returns tx hash or null. */
    async setRoot(args: { root: string }): Promise<`0x${string}` | null> {
      if (!isConfigured() || !config.merkleRootRegistryAddress) return null;
      return getWalletClient().writeContract({
        address: config.merkleRootRegistryAddress as `0x${string}`,
        abi: MERKLE_ROOT_REGISTRY_ABI,
        functionName: "setRoot",
        args: [padBytes32(args.root)],
        account: getAccount(),
        chain: zkSyncSepolia,
      });
    },

    /** Revoke a Merkle root. Returns tx hash or null. */
    async revokeRoot(root: string): Promise<`0x${string}` | null> {
      if (!isConfigured() || !config.merkleRootRegistryAddress) return null;
      return getWalletClient().writeContract({
        address: config.merkleRootRegistryAddress as `0x${string}`,
        abi: MERKLE_ROOT_REGISTRY_ABI,
        functionName: "revokeRoot",
        args: [padBytes32(root)],
        account: getAccount(),
        chain: zkSyncSepolia,
      });
    },

    async verifyActiveRoot(root: string): Promise<boolean | null> {
      if (!isConfigured() || !config.merkleRootRegistryAddress) return null;
      try {
        const result = await getPublicClient().readContract({
          address: config.merkleRootRegistryAddress as `0x${string}`,
          abi: MERKLE_ROOT_REGISTRY_ABI,
          functionName: "getRoot",
          args: [padBytes32(root)],
        });
        return Boolean(result[1]);
      } catch {
        return null;
      }
    },
  },

  // ── AuthAuditTrail ────────────────────────────────
  auditTrail: {
    /** Anchor an audit event hash on-chain. Returns tx hash or null. */
    async anchorEvent(eventHash: string): Promise<`0x${string}` | null> {
      if (!isConfigured() || !config.auditContractAddress) return null;
      return getWalletClient().writeContract({
        address: config.auditContractAddress as `0x${string}`,
        abi: AUDIT_TRAIL_ABI,
        functionName: "anchorEvent",
        args: [padBytes32(eventHash)],
        account: getAccount(),
        chain: zkSyncSepolia,
      });
    },

    async verifyEvent(eventHash: string): Promise<boolean | null> {
      if (!isConfigured() || !config.auditContractAddress) return null;
      try {
        const result = await getPublicClient().readContract({
          address: config.auditContractAddress as `0x${string}`,
          abi: AUDIT_TRAIL_ABI,
          functionName: "verifyEvent",
          args: [padBytes32(eventHash)],
        });
        return Boolean(result[0]);
      } catch {
        return null;
      }
    },
  },

  /** Wait for a tx to be mined; returns blockNumber or null. */
  async waitForTx(hash: `0x${string}`): Promise<{ blockNumber: number; status: "success" | "failed" } | null> {
    if (!isConfigured()) return null;
    try {
      const receipt = await getPublicClient().waitForTransactionReceipt({ hash, timeout: 60_000 });
      return {
        blockNumber: Number(receipt.blockNumber),
        status: receipt.status === "success" ? "success" : "failed",
      };
    } catch {
      return null;
    }
  },
};

export { formatEther, parseEther };
