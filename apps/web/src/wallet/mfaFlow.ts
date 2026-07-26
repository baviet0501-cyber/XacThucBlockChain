import {
  createWalletClient,
  custom,
  parseAbi,
  toHex,
  type Address,
  type Chain,
  type Hash,
} from "viem";
import { walletProofApi } from "../api";
import type { EnrollmentMetadataResponse } from "@blockchain-mfa/shared";
import {
  connectMetaMask,
  observeMetaMask,
  signSiweMessage,
  type Eip1193Provider,
} from "./metamask";

const commitmentAbi = parseAbi(["function register(bytes32 commitment, bytes32 uidHash)"]);
const merkleRootAbi = parseAbi([
  "function setRoot(bytes32 root)",
  "function revokeRoot(address user, bytes32 root)",
]);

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
  requiredChainId?: number,
  onAbort?: (error: Error) => void
): WalletOperation {
  const account = expectedAccount.toLowerCase();
  let generation = 0;
  let aborted = false;
  let abortReason = "Wallet enrollment operation aborted";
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
    requiredChainId,
    () => abort("Wallet enrollment operation aborted after wallet account or chain changed"),
    (error) => abort(`Wallet enrollment operation aborted after malformed wallet event: ${error.message}`)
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
      abortReason = "Wallet enrollment operation disposed";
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
        abort("Wallet enrollment operation aborted because the active account changed");
        throw new Error(abortReason);
      }
      if (requiredChainId !== undefined && activeChain !== requiredChainId) {
        abort(`Wallet enrollment operation aborted because chain ${requiredChainId} is no longer active`);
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
  purpose: "enroll" | "revoke" | "rotate" | "login",
  requiredChainId?: number,
  options: {
    onAbort?: (error: Error) => void;
    onOperation?: (operation: WalletOperation) => void;
    mfaChallengeId?: string;
  } = {}
) {
  const session = await connectMetaMask(provider, requiredChainId);
  const operation = createWalletOperation(provider, session.account, requiredChainId, options.onAbort);
  options.onOperation?.(operation);
  try {
    if (purpose === "login" && !options.mfaChallengeId) throw new Error("MFA challenge ID is required for wallet login");
    const challengeRequest = purpose === "login"
      ? { address: session.account, purpose, mfaChallengeId: options.mfaChallengeId! } as const
      : { address: session.account, purpose } as const;
    const challenge = await operation.run(() => walletProofApi.createChallenge(challengeRequest));
    const signature = await operation.run(() => signSiweMessage(provider, session.account, challenge.message, requiredChainId));
    const verified = await operation.run(() => walletProofApi.verifyChallenge({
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
  operation?: WalletOperation,
  attempts = 60,
  pollMs = 1_000
): Promise<"success" | "reverted"> {
  for (let attempt = 0; attempt < attempts; attempt++) {
    await operation?.checkpoint();
    const receipt = await provider.request({ method: "eth_getTransactionReceipt", params: [hash] });
    await operation?.checkpoint();
    if (receipt && typeof receipt === "object") {
      const status = (receipt as { status?: unknown }).status;
      if (status === "0x1") return "success";
      if (status === "0x0") return "reverted";
    }
    if (attempt + 1 < attempts) await new Promise((resolve) => setTimeout(resolve, pollMs));
    await operation?.checkpoint();
  }
  throw new Error("Wallet registry transaction receipt timed out");
}

async function submitRegistryTransaction(
  provider: Eip1193Provider,
  account: string,
  metadata: EnrollmentMetadataResponse,
  address: string,
  abi: typeof commitmentAbi | typeof merkleRootAbi,
  functionName: "register" | "setRoot" | "revokeRoot",
  args: readonly unknown[],
  operation?: WalletOperation
): Promise<Hash> {
  const transport = custom(provider);
  const walletClient = createWalletClient({ account: account as Address, chain: chainForEnrollmentMetadata(metadata), transport });
  await operation?.checkpoint();
  const hash = await walletClient.writeContract({
    address: address as Address,
    abi,
    functionName,
    args: args as never,
  });
  await operation?.checkpoint();
  if (await waitForReceipt(provider, hash, operation) !== "success") {
    throw new Error("Registry transaction reverted");
  }
  return hash;
}

/** Constructs the EIP-1193 transaction context from trusted enrollment metadata. */
export function chainForEnrollmentMetadata(metadata: Pick<EnrollmentMetadataResponse, "chainId">): Chain {
  if (!Number.isSafeInteger(metadata.chainId) || metadata.chainId < 1) {
    throw new Error("Enrollment metadata has an invalid chain ID");
  }
  return {
    id: metadata.chainId,
    name: `Enrollment chain ${metadata.chainId}`,
    nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
    rpcUrls: { default: { http: [] }, public: { http: [] } },
  };
}

export async function registerZkPassOnChain(
  provider: Eip1193Provider,
  account: string,
  metadata: EnrollmentMetadataResponse,
  commitment: string,
  uidHash: string,
  operation?: WalletOperation
): Promise<Hash | undefined> {
  if (!metadata.requiresClientTransactions) return undefined;
  if (!metadata.commitmentRegistryAddress) throw new Error("Commitment registry address is unavailable");
  return submitRegistryTransaction(
    provider,
    account,
    metadata,
    metadata.commitmentRegistryAddress,
    commitmentAbi,
    "register",
    [fieldBytes32(commitment), uidHash as Hash],
    operation
  );
}

export async function registerZkAuthOnChain(
  provider: Eip1193Provider,
  account: string,
  metadata: EnrollmentMetadataResponse,
  merkleRoot: string,
  operation?: WalletOperation
): Promise<Hash | undefined> {
  if (!metadata.requiresClientTransactions) return undefined;
  if (!metadata.merkleRootRegistryAddress) throw new Error("Merkle root registry address is unavailable");
  return submitRegistryTransaction(
    provider,
    account,
    metadata,
    metadata.merkleRootRegistryAddress,
    merkleRootAbi,
    "setRoot",
    [fieldBytes32(merkleRoot)],
    operation
  );
}

export async function revokeZkAuthRootOnChain(
  provider: Eip1193Provider,
  account: string,
  metadata: EnrollmentMetadataResponse,
  merkleRoot: string,
  operation?: WalletOperation
): Promise<Hash | undefined> {
  if (!metadata.requiresClientTransactions) return undefined;
  if (!metadata.merkleRootRegistryAddress) throw new Error("Merkle root registry address is unavailable");
  return submitRegistryTransaction(
    provider,
    account,
    metadata,
    metadata.merkleRootRegistryAddress,
    merkleRootAbi,
    "revokeRoot",
    [account as Address, fieldBytes32(merkleRoot)],
    operation
  );
}
