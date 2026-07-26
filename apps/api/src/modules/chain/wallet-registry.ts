import { decodeFunctionData } from "viem";
import { AppError } from "@blockchain-mfa/shared";
import { chainClient } from "./client.js";

const merkleRootEnrollmentAbi = [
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
] as const;

export function sameAddress(left: string | null | undefined, right: string | null | undefined): boolean {
  return Boolean(left && right && left.toLowerCase() === right.toLowerCase());
}

export function registryBytes32(value: string): `0x${string}` {
  const normalized = value.trim();
  if (/^0x[0-9a-fA-F]{64}$/.test(normalized)) return normalized.toLowerCase() as `0x${string}`;
  if (/^[0-9]+$/.test(normalized)) {
    return `0x${BigInt(normalized).toString(16).padStart(64, "0")}` as `0x${string}`;
  }
  if (/^[0-9a-fA-F]{1,64}$/.test(normalized)) {
    return `0x${normalized.toLowerCase().padStart(64, "0")}` as `0x${string}`;
  }
  throw new AppError("ZK_002", 400, "Invalid bytes32 registry value");
}

export function isExpectedMerkleRootRegistration(input: string | undefined, root: string): boolean {
  if (!input) return false;
  try {
    const decoded = decodeFunctionData({ abi: merkleRootEnrollmentAbi, data: input as `0x${string}` });
    return decoded.functionName === "setRoot" &&
      decoded.args?.[0]?.toLowerCase() === registryBytes32(root).toLowerCase();
  } catch {
    return false;
  }
}

export function isExpectedMerkleRootRevocation(
  input: string | undefined,
  user: string,
  root: string
): boolean {
  if (!input) return false;
  try {
    const decoded = decodeFunctionData({ abi: merkleRootEnrollmentAbi, data: input as `0x${string}` });
    return decoded.functionName === "revokeRoot" &&
      decoded.args?.[0]?.toLowerCase() === user.toLowerCase() &&
      decoded.args?.[1]?.toLowerCase() === registryBytes32(root).toLowerCase();
  } catch {
    return false;
  }
}

async function chainStateMatches(check: () => Promise<boolean>): Promise<boolean> {
  try {
    return await check();
  } catch {
    return false;
  }
}

export async function confirmWalletScopedTransaction(input: {
  action: string;
  transactionHash?: string;
  walletAddress: string;
  registryAddress: string | null;
  isActive: () => Promise<boolean>;
  hasExpectedCall: (transactionInput: string | undefined) => boolean;
}): Promise<void> {
  if (!input.transactionHash) {
    throw new AppError("BLOCKCHAIN_001", 422, `${input.action} transaction from the bound wallet is required`);
  }
  const receipt = await chainClient.waitForTx(input.transactionHash as `0x${string}`);
  if (
    !receipt ||
    receipt.status !== "success" ||
    !sameAddress(receipt.from, input.walletAddress) ||
    !sameAddress(receipt.to, input.registryAddress) ||
    !input.hasExpectedCall(receipt.input)
  ) {
    throw new AppError("BLOCKCHAIN_002", 409, `${input.action} transaction was not confirmed for the bound wallet`);
  }
  if (!await chainStateMatches(input.isActive)) {
    throw new AppError("BLOCKCHAIN_002", 409, `${input.action} is not active for the bound wallet`);
  }
}
