import {
  createWalletClient,
  custom,
  parseAbi,
  toHex,
  type Address,
  type Hash,
} from "viem";
import { zkSyncSepoliaTestnet } from "viem/chains";
import { walletMfaApi } from "../api";
import {
  connectMetaMask,
  signSiweMessage,
  type Eip1193Provider,
} from "./metamask";

const commitmentAbi = parseAbi(["function register(bytes32 commitment, bytes32 uidHash)"]);
const merkleRootAbi = parseAbi(["function setRoot(bytes32 root)"]);

export function injectedMetaMask(): Eip1193Provider {
  const ethereum = (window as typeof window & { ethereum?: Eip1193Provider }).ethereum;
  if (!ethereum) throw new Error("MetaMask is required");
  return ethereum;
}

export async function authorizeWallet(
  provider: Eip1193Provider,
  purpose: "bind" | "login" | "rebind",
  options: { mfaChallengeId?: string; recoveryToken?: string } = {}
) {
  const session = await connectMetaMask(provider);
  const challenge = await walletMfaApi.createChallenge({
    address: session.account,
    purpose,
    ...options,
  });
  const signature = await signSiweMessage(provider, session.account, challenge.message);
  const verified = await walletMfaApi.verifyChallenge({
    challengeId: challenge.challengeId,
    address: session.account,
    signature,
  });
  return { provider, account: session.account, walletProofToken: verified.walletProofToken };
}

function fieldBytes32(value: string): Hash {
  return toHex(BigInt(value), { size: 32 });
}

async function waitForReceipt(provider: Eip1193Provider, hash: Hash): Promise<void> {
  for (let attempt = 0; attempt < 60; attempt++) {
    const receipt = await provider.request({ method: "eth_getTransactionReceipt", params: [hash] });
    if (receipt && typeof receipt === "object") {
      const status = (receipt as { status?: unknown }).status;
      if (status === "0x1") return;
      if (status === "0x0") throw new Error("Wallet MFA registry transaction reverted");
    }
    await new Promise((resolve) => setTimeout(resolve, 1_000));
  }
  throw new Error("Wallet MFA registry transaction receipt timed out");
}

export async function registerWalletFactors(
  provider: Eip1193Provider,
  account: string,
  prepared: {
    requiresTransactions: boolean;
    commitment: string;
    uidHash: string;
    merkleRoot: string;
    commitmentRegistryAddress?: string;
    merkleRootRegistryAddress?: string;
  }
): Promise<{ commitmentTxHash?: Hash; rootTxHash?: Hash }> {
  if (!prepared.requiresTransactions) return {};
  if (!prepared.commitmentRegistryAddress || !prepared.merkleRootRegistryAddress) {
    throw new Error("Wallet MFA registry addresses are unavailable");
  }
  const transport = custom(provider);
  const walletClient = createWalletClient({ account: account as Address, chain: zkSyncSepoliaTestnet, transport });
  const commitmentTxHash = await walletClient.writeContract({
    address: prepared.commitmentRegistryAddress as Address,
    abi: commitmentAbi,
    functionName: "register",
    args: [fieldBytes32(prepared.commitment), prepared.uidHash as Hash],
  });
  await waitForReceipt(provider, commitmentTxHash);
  const rootTxHash = await walletClient.writeContract({
    address: prepared.merkleRootRegistryAddress as Address,
    abi: merkleRootAbi,
    functionName: "setRoot",
    args: [fieldBytes32(prepared.merkleRoot)],
  });
  await waitForReceipt(provider, rootTxHash);
  return { commitmentTxHash, rootTxHash };
}
