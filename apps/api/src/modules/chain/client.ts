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

// ─── Configured chain definition ────────────────────
const configuredChain = defineChain({
  id: config.chainId,
  name: "Configured EVM Chain",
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
      { name: "uidHash", type: "bytes32" },
    ],
    outputs: [],
    stateMutability: "nonpayable",
  },
  {
    type: "function",
    name: "revoke",
    inputs: [
      { name: "user", type: "address" },
      { name: "commitment", type: "bytes32" },
    ],
    outputs: [],
    stateMutability: "nonpayable",
  },
  {
    type: "function",
    name: "verify",
    inputs: [
      { name: "user", type: "address" },
      { name: "commitment", type: "bytes32" },
    ],
    outputs: [{ name: "active", type: "bool" }],
    stateMutability: "view",
  },
] as const;

const MERKLE_ROOT_REGISTRY_ABI = [
  {
    type: "function",
    name: "getRoot",
    inputs: [
      { name: "user", type: "address" },
      { name: "root", type: "bytes32" },
    ],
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
    inputs: [
      { name: "user", type: "address" },
      { name: "root", type: "bytes32" },
    ],
    outputs: [],
    stateMutability: "nonpayable",
  },
  {
    type: "function",
    name: "verify",
    inputs: [
      { name: "user", type: "address" },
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

function hasBaseChainConfig(): boolean {
  return !!(config.rpcUrl && config.privateKey);
}

function isConfigured(): boolean {
  return config.isStrictBlockchainMode && config.hasChainConfig;
}

function getCommitmentRegistryAddress() {
  return isConfigured() ? config.commitmentRegistryAddress : undefined;
}

function getMerkleRootRegistryAddress() {
  return isConfigured() ? config.merkleRootRegistryAddress : undefined;
}

function getAuditContractAddress() {
  return isConfigured() ? config.auditContractAddress : undefined;
}

export function createChainAccount(privateKey: string) {
  let pk = privateKey;
  if (!pk.startsWith("0x")) pk = "0x" + pk;
  return privateKeyToAccount(pk as `0x${string}`, { nonceManager });
}

function getAccount() {
  if (!hasBaseChainConfig()) throw new Error("RPC_URL and PRIVATE_KEY are required");
  if (!_account) {
    _account = createChainAccount(config.privateKey!);
  }
  return _account;
}

function getWalletClient() {
  if (!hasBaseChainConfig()) throw new Error("RPC_URL and PRIVATE_KEY are required");
  if (!_walletClient) {
    _walletClient = createWalletClient({
      account: getAccount(),
      chain: configuredChain,
      transport: http(config.rpcUrl),
    });
  }
  return _walletClient;
}

function getPublicClient() {
  if (!hasBaseChainConfig()) throw new Error("RPC_URL and PRIVATE_KEY are required");
  if (!_publicClient) {
    _publicClient = createPublicClient({
      chain: configuredChain,
      transport: http(config.rpcUrl),
    });
  }
  return _publicClient;
}

// ─── Helpers ────────────────────────────────────────

function padBytes32(value: string): `0x${string}` {
  const rawValue = value.trim();
  if (!rawValue) throw new Error("bytes32 value is empty");

  let hex: string;
  if (/^0x[0-9a-fA-F]+$/i.test(rawValue)) {
    hex = rawValue.slice(2);
  } else if (/^[0-9]+$/.test(rawValue)) {
    const asBigInt = BigInt(rawValue);
    if (asBigInt > (1n << 256n) - 1n) throw new Error("bytes32 value out of range");
    hex = asBigInt.toString(16);
  } else if (/^[0-9a-fA-F]+$/.test(rawValue)) {
    hex = rawValue;
  } else {
    throw new Error("invalid bytes32 value");
  }

  if (hex.length > 64) throw new Error("bytes32 value too large");
  return `0x${hex.toLowerCase().padStart(64, "0")}` as `0x${string}`;
}

export { padBytes32 };

function normalizeUidHash(value: string): `0x${string}` {
  const match = /^(?:0x)?([0-9a-fA-F]{64})$/.exec(value.trim());
  if (!match) throw new Error("uidHash must be a 32-byte hex value");
  return `0x${match[1].toLowerCase()}` as `0x${string}`;
}

export { normalizeUidHash };

// ─── Public API ─────────────────────────────────────

export const chainClient = {
  /** True only when strict mode explicitly enables real on-chain operations. */
  get enabled() {
    return isConfigured();
  },

  /** Deployer account address (read-only). */
  get address() {
    return isConfigured() ? getAccount().address : null;
  },

  /** Registry destinations fixed by server configuration, never by request input. */
  get registryAddresses() {
    return {
      commitment: getCommitmentRegistryAddress() ?? null,
      merkleRoot: getMerkleRootRegistryAddress() ?? null,
    };
  },

  async getChainId(): Promise<number | null> {
    if (!isConfigured()) return null;
    try {
      return await getPublicClient().getChainId();
    } catch {
      return null;
    }
  },

  async getBlockNumber(): Promise<number | null> {
    if (!isConfigured()) return null;
    try {
      return Number(await getPublicClient().getBlockNumber());
    } catch {
      return null;
    }
  },

  /** True only when the configured address has deployed bytecode on the live chain. */
  async hasContractCode(address: string): Promise<boolean> {
    if (!isConfigured()) return false;
    try {
      const bytecode = await getPublicClient().getBytecode({
        address: address as `0x${string}`,
      });
      return Boolean(bytecode && bytecode !== "0x");
    } catch {
      return false;
    }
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
      const address = getCommitmentRegistryAddress();
      if (!address) return null;
      const hash = await getWalletClient().writeContract({
        address: address as `0x${string}`,
        abi: COMMITMENT_REGISTRY_ABI,
        functionName: "register",
        args: [padBytes32(args.commitment), normalizeUidHash(args.uidHash)],
        account: getAccount(),
        chain: configuredChain,
      });
      return hash;
    },

    /** Revoke a ZKPass commitment on-chain. Returns tx hash or null. */
    async revoke(commitment: string, user: string = getAccount().address): Promise<`0x${string}` | null> {
      const address = getCommitmentRegistryAddress();
      if (!address) return null;
      return getWalletClient().writeContract({
        address: address as `0x${string}`,
        abi: COMMITMENT_REGISTRY_ABI,
        functionName: "revoke",
        args: [user as `0x${string}`, padBytes32(commitment)],
        account: getAccount(),
        chain: configuredChain,
      });
    },

    /** Read-only: is the commitment still active on-chain? */
    async verify(commitment: string, user: string = getAccount().address): Promise<boolean | null> {
      const address = getCommitmentRegistryAddress();
      if (!address) return null;
      try {
        const active = await getPublicClient().readContract({
          address: address as `0x${string}`,
          abi: COMMITMENT_REGISTRY_ABI,
          functionName: "verify",
          args: [user as `0x${string}`, padBytes32(commitment)],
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
      const address = getMerkleRootRegistryAddress();
      if (!address) return null;
      return getWalletClient().writeContract({
        address: address as `0x${string}`,
        abi: MERKLE_ROOT_REGISTRY_ABI,
        functionName: "setRoot",
        args: [padBytes32(args.root)],
        account: getAccount(),
        chain: configuredChain,
      });
    },

    /** Revoke a Merkle root. Returns tx hash or null. */
    async revokeRoot(root: string, user: string = getAccount().address): Promise<`0x${string}` | null> {
      const address = getMerkleRootRegistryAddress();
      if (!address) return null;
      return getWalletClient().writeContract({
        address: address as `0x${string}`,
        abi: MERKLE_ROOT_REGISTRY_ABI,
        functionName: "revokeRoot",
        args: [user as `0x${string}`, padBytes32(root)],
        account: getAccount(),
        chain: configuredChain,
      });
    },

    async verifyActiveRoot(root: string, user: string = getAccount().address): Promise<boolean | null> {
      const address = getMerkleRootRegistryAddress();
      if (!address) return null;
      try {
        const result = await getPublicClient().readContract({
          address: address as `0x${string}`,
          abi: MERKLE_ROOT_REGISTRY_ABI,
          functionName: "getRoot",
          args: [user as `0x${string}`, padBytes32(root)],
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
      const address = getAuditContractAddress();
      if (!address) return null;
      return getWalletClient().writeContract({
        address: address as `0x${string}`,
        abi: AUDIT_TRAIL_ABI,
        functionName: "anchorEvent",
        args: [padBytes32(eventHash)],
        account: getAccount(),
        chain: configuredChain,
      });
    },

    async verifyEvent(eventHash: string): Promise<boolean | null> {
      const address = getAuditContractAddress();
      if (!address) return null;
      try {
        const result = await getPublicClient().readContract({
          address: address as `0x${string}`,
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

  /** Wait for a tx to be mined; returns the fields needed to validate its origin and destination. */
  async waitForTx(hash: `0x${string}`): Promise<{
    blockNumber: number;
    status: "success" | "failed";
    from: string;
    to: string | null;
  } | null> {
    if (!isConfigured()) return null;
    try {
      const receipt = await getPublicClient().waitForTransactionReceipt({ hash, timeout: 60_000 });
      return {
        blockNumber: Number(receipt.blockNumber),
        status: receipt.status === "success" ? "success" : "failed",
        from: receipt.from,
        to: receipt.to,
      };
    } catch {
      return null;
    }
  },
};

export { formatEther, parseEther };
