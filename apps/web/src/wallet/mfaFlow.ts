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
  MFA_CHAIN_ID,
  observeMetaMask,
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

export interface WalletOperation {
  readonly provider: Eip1193Provider;
  readonly account: string;
  readonly generation: number;
  checkpoint(): Promise<void>;
  run<T>(work: () => Promise<T>): Promise<T>;
  abort(reason?: string): void;
  dispose(): void;
}

export function createWalletOperation(
  provider: Eip1193Provider,
  expectedAccount: string,
  onAbort?: (error: Error) => void
): WalletOperation {
  const account = expectedAccount.toLowerCase();
  let generation = 0;
  let aborted = false;
  let abortReason = "Wallet MFA operation aborted";
  const abort = (reason = abortReason) => {
    generation++;
    if (!aborted) {
      aborted = true;
      abortReason = reason;
      onAbort?.(new Error(reason));
    }
  };
  const unsubscribe = observeMetaMask(
    provider,
    () => abort("Wallet MFA operation aborted after wallet account or chain changed"),
    (error) => abort(`Wallet MFA operation aborted after malformed wallet event: ${error.message}`)
  );
  let disposed = false;

  const operation: WalletOperation = {
    provider,
    account,
    get generation() { return generation; },
    abort,
    dispose() {
      if (disposed) return;
      generation++;
      aborted = true;
      abortReason = "Wallet MFA operation disposed";
      disposed = true;
      unsubscribe();
    },
    async checkpoint() {
      const expectedGeneration = generation;
      if (aborted) throw new Error(abortReason);
      const [accountsValue, chainValue] = await Promise.all([
        provider.request({ method: "eth_accounts" }),
        provider.request({ method: "eth_chainId" }),
      ]);
      if (aborted || generation !== expectedGeneration) throw new Error(abortReason);
      const activeAccount = Array.isArray(accountsValue) && typeof accountsValue[0] === "string"
        ? accountsValue[0].toLowerCase()
        : "";
      const activeChain = typeof chainValue === "string" ? Number.parseInt(chainValue.slice(2), 16) : NaN;
      if (activeAccount !== account) {
        abort("Wallet MFA operation aborted because the active account changed");
        throw new Error(abortReason);
      }
      if (activeChain !== MFA_CHAIN_ID) {
        abort("Wallet MFA operation aborted because chain 300 is no longer active");
        throw new Error(abortReason);
      }
    },
    async run<T>(work: () => Promise<T>): Promise<T> {
      await operation.checkpoint();
      const result = await work();
      await operation.checkpoint();
      return result;
    },
  };
  return operation;
}

export async function authorizeWallet(
  provider: Eip1193Provider,
  purpose: "bind" | "login" | "rebind",
  options: {
    mfaChallengeId?: string;
    recoveryToken?: string;
    onAbort?: (error: Error) => void;
    onOperation?: (operation: WalletOperation) => void;
  } = {}
) {
  const session = await connectMetaMask(provider);
  const operation = createWalletOperation(provider, session.account, options.onAbort);
  options.onOperation?.(operation);
  const challengeOptions = { mfaChallengeId: options.mfaChallengeId, recoveryToken: options.recoveryToken };
  try {
    const challenge = await operation.run(() => walletMfaApi.createChallenge({
      address: session.account,
      purpose,
      ...challengeOptions,
    }));
    const signature = await operation.run(() => signSiweMessage(provider, session.account, challenge.message));
    const verified = await operation.run(() => walletMfaApi.verifyChallenge({
      challengeId: challenge.challengeId,
      address: session.account,
      signature,
    }));
    return { provider, account: session.account, walletProofToken: verified.walletProofToken, operation };
  } catch (error) {
    operation.dispose();
    throw error;
  }
}

function fieldBytes32(value: string): Hash {
  return toHex(BigInt(value), { size: 32 });
}

async function waitForReceipt(
  provider: Eip1193Provider,
  hash: Hash,
  operation?: WalletOperation
): Promise<void> {
  for (let attempt = 0; attempt < 60; attempt++) {
    await operation?.checkpoint();
    const receipt = await provider.request({ method: "eth_getTransactionReceipt", params: [hash] });
    await operation?.checkpoint();
    if (receipt && typeof receipt === "object") {
      const status = (receipt as { status?: unknown }).status;
      if (status === "0x1") return;
      if (status === "0x0") throw new Error("Wallet MFA registry transaction reverted");
    }
    await new Promise((resolve) => setTimeout(resolve, 1_000));
    await operation?.checkpoint();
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
  },
  operation?: WalletOperation
): Promise<{ commitmentTxHash?: Hash; rootTxHash?: Hash }> {
  if (!prepared.requiresTransactions) return {};
  if (!prepared.commitmentRegistryAddress || !prepared.merkleRootRegistryAddress) {
    throw new Error("Wallet MFA registry addresses are unavailable");
  }
  const transport = custom(provider);
  const walletClient = createWalletClient({ account: account as Address, chain: zkSyncSepoliaTestnet, transport });
  await operation?.checkpoint();
  const commitmentTxHash = await walletClient.writeContract({
    address: prepared.commitmentRegistryAddress as Address,
    abi: commitmentAbi,
    functionName: "register",
    args: [fieldBytes32(prepared.commitment), prepared.uidHash as Hash],
  });
  await operation?.checkpoint();
  await waitForReceipt(provider, commitmentTxHash, operation);
  await operation?.checkpoint();
  const rootTxHash = await walletClient.writeContract({
    address: prepared.merkleRootRegistryAddress as Address,
    abi: merkleRootAbi,
    functionName: "setRoot",
    args: [fieldBytes32(prepared.merkleRoot)],
  });
  await operation?.checkpoint();
  await waitForReceipt(provider, rootTxHash, operation);
  await operation?.checkpoint();
  return { commitmentTxHash, rootTxHash };
}
