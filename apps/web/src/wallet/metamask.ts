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

function requireAddress(value: unknown, label = "wallet account"): string {
  if (typeof value !== "string" || !ADDRESS_PATTERN.test(value)) {
    throw new Error(`Invalid ${label}`);
  }
  return value.toLowerCase();
}

function parseChainId(value: unknown): number {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]+$/.test(value)) {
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
  if (!input.domain.trim()) throw new Error("SIWE domain is required");
  if (!input.uri.trim()) throw new Error("SIWE URI is required");
  if (!/^[a-zA-Z0-9]{8,}$/.test(input.nonce)) throw new Error("Invalid SIWE nonce");
  if (Number.isNaN(Date.parse(input.issuedAt))) throw new Error("Invalid SIWE issued-at time");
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
  if (typeof signature !== "string" || !signature.startsWith("0x")) {
    throw new Error("MetaMask returned an invalid signature");
  }
  return signature;
}

export function observeMetaMask(
  provider: Eip1193Provider,
  onChange: (change: MetaMaskChange) => void
): () => void {
  if (!provider.on || !provider.removeListener) throw new Error("Wallet events are unavailable");
  const accountsChanged = (value: unknown) => {
    onChange({ type: "accountsChanged", accounts: requireAccounts(value) });
  };
  const chainChanged = (value: unknown) => {
    const chainId = parseChainId(value);
    onChange({ type: "chainChanged", chainId, supported: chainId === MFA_CHAIN_ID });
  };
  provider.on("accountsChanged", accountsChanged);
  provider.on("chainChanged", chainChanged);
  return () => {
    provider.removeListener?.("accountsChanged", accountsChanged);
    provider.removeListener?.("chainChanged", chainChanged);
  };
}
