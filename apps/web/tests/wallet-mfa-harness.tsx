import React from "react";
import { createRoot, type Root } from "react-dom/client";
import { MemoryRouter } from "react-router-dom";
import { I18nProvider } from "../src/hooks/useI18n";
import { EnrollWalletMfaPage, type EnrollWalletMfaServices } from "../src/pages/EnrollWalletMfaPage";
import { LoginPage, type WalletLoginServices } from "../src/pages/LoginPage";
import { createWalletOperation } from "../src/wallet/mfaFlow";
import type { Eip1193Provider } from "../src/wallet/metamask";

const ADDRESS = "0x1234567890abcdef1234567890abcdef12345678";
const proof = {
  pi_a: ["0", "0"] as [string, string],
  pi_b: [["0", "0"], ["0", "0"]] as [[string, string], [string, string]],
  pi_c: ["0", "0"] as [string, string],
  pub_signals: ["1", "2"],
};

class MockProvider implements Eip1193Provider {
  listeners = new Map<string, (...args: unknown[]) => void>();
  account = ADDRESS;
  chainId = "0x12c";

  async request({ method }: { method: string }): Promise<unknown> {
    if (method === "eth_accounts" || method === "eth_requestAccounts") return [this.account];
    if (method === "eth_chainId") return this.chainId;
    throw new Error(`unexpected provider method: ${method}`);
  }

  on(event: string, listener: (...args: unknown[]) => void) { this.listeners.set(event, listener); }
  removeListener(event: string) { this.listeners.delete(event); }
  abortAccount() {
    this.account = "0x0000000000000000000000000000000000000001";
    this.listeners.get("accountsChanged")?.([this.account]);
  }
}

declare global {
  interface Window {
    __walletHarness?: {
      calls: string[];
      provider: MockProvider;
      decryptCount: number;
      loggedIn: boolean;
      authorizedChallenge?: string;
    };
  }
}

let root: Root | null = null;

function render(element: React.ReactElement) {
  root?.unmount();
  document.body.innerHTML = '<div id="wallet-harness"></div>';
  root = createRoot(document.getElementById("wallet-harness")!);
  root.render(<MemoryRouter>{<I18nProvider>{element}</I18nProvider>}</MemoryRouter>);
}

function state() {
  const provider = new MockProvider();
  const value = { calls: [] as string[], provider, decryptCount: 0, loggedIn: false, authorizedChallenge: undefined as string | undefined };
  window.__walletHarness = value;
  return value;
}

export function mountEnrollment(abortDuringPreparation = false) {
  const harness = state();
  const services: EnrollWalletMfaServices = {
    getProvider: () => harness.provider,
    authorize: async (provider, onAbort) => {
      harness.calls.push("authorize-bind");
      return { provider, account: ADDRESS, walletProofToken: "bind-proof", operation: createWalletOperation(provider, ADDRESS, onAbort) };
    },
    createArtifacts: async () => {
      harness.calls.push("artifacts");
      return { treeJson: "{}", merkleRoot: "2", baseStep: 3, otpauthUri: "otpauth://test", qrCode: "data:image/png;base64,AA==" };
    },
    buildPreparation: async () => {
      harness.calls.push("proofs-encrypt");
      if (abortDuringPreparation) harness.provider.abortAccount();
      return { commitment: "1", ciphertext: "cipher", zkpassProof: proof, zkauthProof: proof };
    },
    register: async () => {
      harness.calls.push("transactions");
      return {};
    },
  };
  render(<EnrollWalletMfaPage services={services} />);
}

export function mountLogin(mode: "direct" | "password", abortDuringZkauth = false) {
  const harness = state();
  const services: WalletLoginServices = {
    getProvider: () => harness.provider,
    authorize: async (provider, challengeId, onAbort) => {
      harness.calls.push("authorize-login");
      harness.authorizedChallenge = challengeId;
      return { provider, account: ADDRESS, walletProofToken: "login-proof", operation: createWalletOperation(provider, ADDRESS, onAbort) };
    },
    decrypt: async () => {
      harness.calls.push("decrypt");
      harness.decryptCount++;
      return { version: 1, walletAddress: ADDRESS, zkPassSecret: "1", zkAuth: { treeJson: "{}", root: "2", baseStep: 3 } };
    },
    buildZkpass: async () => {
      harness.calls.push("zkpass-proof");
      return proof;
    },
    buildZkauth: async () => {
      harness.calls.push("zkauth-proof");
      if (abortDuringZkauth) harness.provider.abortAccount();
      return proof;
    },
  };
  render(<LoginPage
    walletServices={services}
    onLogin={() => {
      harness.calls.push("onLogin");
      harness.loggedIn = true;
    }}
  />);
  return mode;
}
