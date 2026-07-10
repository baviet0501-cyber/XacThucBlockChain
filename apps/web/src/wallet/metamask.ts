import { verifyMessage, type Address, type Hex } from "viem";

export const MFA_CHAIN_ID = 300;
export const MFA_CHAIN_ID_HEX = "0x12c";

export interface Eip1193Request {
  method: string;
  params?: readonly unknown[] | object;
}

export interface Eip1193Provider {
  request(args: Eip1193Request): Promise<unknown>;
  on?(event: string, listener: (...args: unknown[]) => void): void;
  removeListener?(event: string, listener: (...args: unknown[]) => void): void;
}

export interface MetaMaskSession {
  account: string;
  chainId: typeof MFA_CHAIN_ID;
}

export type MetaMaskChange =
  | { type: "accountsChanged"; accounts: string[] }
  | { type: "chainChanged"; chainId: number; supported: boolean };

export interface SiweMessageInput {
  domain: string;
  uri: string;
  walletAddress: string;
  nonce: string;
  issuedAt: string;
  statement?: string;
}

const ADDRESS_PATTERN = /^0x[0-9a-fA-F]{40}$/;
const RFC3339_UTC_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const SIGNATURE_PATTERN = /^0x[0-9a-fA-F]{130}$/;

function hasLineBreak(value: string): boolean {
  return value.includes("\r") || value.includes("\n");
}

function requireAddress(value: unknown, label = "wallet account"): string {
  if (typeof value !== "string" || value.length !== 42 || !ADDRESS_PATTERN.test(value)) {
    throw new Error(`Invalid ${label}`);
  }
  return value.toLowerCase();
}

function parseChainId(value: unknown): number {
  if (typeof value !== "string" || value.length > 66 || !/^0x[0-9a-fA-F]+$/.test(value)) {
    throw new Error("Invalid wallet chain ID");
  }
  const chainId = Number.parseInt(value.slice(2), 16);
  if (!Number.isSafeInteger(chainId)) throw new Error("Invalid wallet chain ID");
  return chainId;
}

function requireAccounts(value: unknown): string[] {
  if (!Array.isArray(value)) throw new Error("Invalid wallet accounts response");
  return value.map((account) => requireAddress(account));
}

export async function connectMetaMask(provider: Eip1193Provider): Promise<MetaMaskSession> {
  const requestedAccounts = requireAccounts(await provider.request({ method: "eth_requestAccounts" }));
  if (!requestedAccounts[0]) throw new Error("MetaMask account access is required");

  let chainId = parseChainId(await provider.request({ method: "eth_chainId" }));
  if (chainId !== MFA_CHAIN_ID) {
    await provider.request({
      method: "wallet_switchEthereumChain",
      params: [{ chainId: MFA_CHAIN_ID_HEX }],
    });
    chainId = parseChainId(await provider.request({ method: "eth_chainId" }));
  }

  const accounts = requireAccounts(await provider.request({ method: "eth_accounts" }));
  if (chainId !== MFA_CHAIN_ID) throw new Error("MetaMask must be connected to chain 300");
  if (!accounts[0] || accounts[0] !== requestedAccounts[0]) {
    throw new Error("MetaMask account changed while connecting");
  }
  return { account: accounts[0], chainId: MFA_CHAIN_ID };
}

export function createSiweMessage(input: SiweMessageInput): string {
  const address = requireAddress(input.walletAddress);
  if (!input.domain || input.domain.length > 255 || hasLineBreak(input.domain)) {
    throw new Error("Invalid SIWE domain");
  }
  if (!input.uri || input.uri.length > 2_048 || hasLineBreak(input.uri)) {
    throw new Error("Invalid SIWE URI");
  }
  let parsedUri: URL;
  try {
    parsedUri = new URL(input.uri);
  } catch {
    throw new Error("Invalid SIWE URI");
  }
  if (parsedUri.host !== input.domain) throw new Error("SIWE domain must match URI host");
  if (input.nonce.length > 64 || !/^[a-zA-Z0-9]{8,}$/.test(input.nonce)) {
    throw new Error("Invalid SIWE nonce");
  }
  if (
    input.issuedAt.length !== 24 ||
    !RFC3339_UTC_PATTERN.test(input.issuedAt) ||
    new Date(input.issuedAt).toISOString() !== input.issuedAt
  ) {
    throw new Error("Invalid SIWE issued-at time");
  }
  if (input.statement && (input.statement.length > 1_024 || hasLineBreak(input.statement))) {
    throw new Error("Invalid SIWE statement");
  }
  const statement = input.statement?.trim() || "Sign in to Blockchain MFA with your wallet.";

  return `${input.domain} wants you to sign in with your Ethereum account:\n${address}\n\n${statement}\n\nURI: ${input.uri}\nVersion: 1\nChain ID: ${MFA_CHAIN_ID}\nNonce: ${input.nonce}\nIssued At: ${input.issuedAt}`;
}

export async function signSiweMessage(
  provider: Eip1193Provider,
  expectedAccount: string,
  message: string
): Promise<string> {
  const account = requireAddress(expectedAccount);
  const accounts = requireAccounts(await provider.request({ method: "eth_accounts" }));
  if (!accounts[0] || accounts[0] !== account) throw new Error("Active MetaMask account does not match");
  const chainId = parseChainId(await provider.request({ method: "eth_chainId" }));
  if (chainId !== MFA_CHAIN_ID) throw new Error("MetaMask must be connected to chain 300");
  const signature = await provider.request({ method: "personal_sign", params: [message, account] });
  if (typeof signature !== "string" || signature.length !== 132 || !SIGNATURE_PATTERN.test(signature)) {
    throw new Error("MetaMask returned an invalid signature");
  }
  try {
    const verified = await verifyMessage({
      address: account as Address,
      message,
      signature: signature as Hex,
    });
    if (!verified) throw new Error("Signature account mismatch");
  } catch {
    throw new Error("MetaMask signature does not match the SIWE message and account");
  }
  return signature;
}

export function observeMetaMask(
  provider: Eip1193Provider,
  onChange: (change: MetaMaskChange) => void,
  onError: (error: Error) => void
): () => void {
  if (!provider.on || !provider.removeListener) throw new Error("Wallet events are unavailable");
  const accountsChanged = (value: unknown) => {
    try {
      onChange({ type: "accountsChanged", accounts: requireAccounts(value) });
    } catch (error) {
      onError(error instanceof Error ? error : new Error(String(error)));
    }
  };
  const chainChanged = (value: unknown) => {
    try {
      const chainId = parseChainId(value);
      onChange({ type: "chainChanged", chainId, supported: chainId === MFA_CHAIN_ID });
    } catch (error) {
      onError(error instanceof Error ? error : new Error(String(error)));
    }
  };
  try {
    provider.on("accountsChanged", accountsChanged);
    provider.on("chainChanged", chainChanged);
  } catch (error) {
    try {
      provider.removeListener("accountsChanged", accountsChanged);
    } catch {
      // Continue so both partially-installed listeners get a cleanup attempt.
    }
    try {
      provider.removeListener("chainChanged", chainChanged);
    } catch {
      // Preserve the original registration error after attempting both removals.
    }
    throw error;
  }
  return () => {
    provider.removeListener?.("accountsChanged", accountsChanged);
    provider.removeListener?.("chainChanged", chainChanged);
  };
}
