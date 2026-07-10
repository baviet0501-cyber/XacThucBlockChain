import React from "react";
import { createRoot, type Root } from "react-dom/client";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { I18nProvider } from "../src/hooks/useI18n";
import { EnrollWalletMfaPage, type EnrollWalletMfaServices } from "../src/pages/EnrollWalletMfaPage";
import { LoginPage, type WalletLoginServices } from "../src/pages/LoginPage";
import { RegisterPage } from "../src/pages/RegisterPage";
import { RecoverWalletPage, type RecoverWalletServices } from "../src/pages/RecoverWalletPage";
import { WalletEnrollmentRoute } from "../src/App";
import App from "../src/App";
import { SecurityPage } from "../src/pages/SecurityPage";
import { clearWalletSetupContext, setWalletSetupContext } from "../src/wallet/setupContext";
import { createWalletOperation, WalletFactorRegistrationError } from "../src/wallet/mfaFlow";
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
      authorizedSetupToken?: string;
      setupToken?: string;
      recoveryPayload?: { email: string; password: string; recoveryCode: string };
      release?: () => void;
    };
  }
}

function LocationProbe() {
  const location = useLocation();
  return <div data-testid="location">{location.pathname}</div>;
}

let root: Root | null = null;

function render(element: React.ReactElement, initialPath = "/") {
  root?.unmount();
  document.body.innerHTML = '<div id="wallet-harness"></div>';
  root = createRoot(document.getElementById("wallet-harness")!);
  root.render(<MemoryRouter initialEntries={[initialPath]}>{<I18nProvider>{element}</I18nProvider>}</MemoryRouter>);
}

export function mountApplication() {
  root?.unmount();
  document.body.innerHTML = '<div id="wallet-harness"></div>';
  root = createRoot(document.getElementById("wallet-harness")!);
  root.render(<App />);
}

function state() {
  const provider = new MockProvider();
  const value = {
    calls: [] as string[],
    provider,
    decryptCount: 0,
    loggedIn: false,
    authorizedChallenge: undefined as string | undefined,
    release: undefined as (() => void) | undefined,
  };
  window.__walletHarness = value;
  return value;
}

export function mountEnrollment(
  abortDuringPreparation = false,
  pauseAt?: "authorize" | "proving",
  setupToken?: string,
  registrationScenario?: "root-retry"
) {
  const harness = state();
  const services: EnrollWalletMfaServices = {
    getProvider: () => harness.provider,
    authorize: async (provider, receivedSetupToken, onAbort, onOperation) => {
      harness.calls.push("authorize-bind");
      harness.authorizedSetupToken = receivedSetupToken;
      const operation = createWalletOperation(provider, ADDRESS, onAbort);
      onOperation(operation);
      if (pauseAt === "authorize") await new Promise<void>((resolve) => { harness.release = resolve; });
      return { provider, account: ADDRESS, walletProofToken: "bind-proof", operation };
    },
    createArtifacts: async () => {
      harness.calls.push("artifacts");
      return { treeJson: "{}", merkleRoot: "2", baseStep: 3, otpauthUri: "otpauth://test", qrCode: "data:image/png;base64,AA==" };
    },
    buildPreparation: async () => {
      harness.calls.push("proofs-encrypt");
      if (pauseAt === "proving") await new Promise<void>((resolve) => { harness.release = resolve; });
      if (abortDuringPreparation) harness.provider.abortAccount();
      return { commitment: "1", ciphertext: "cipher", zkauthTimestep: 4, zkpassProof: proof, zkauthProof: proof };
    },
    register: async (_provider, _account, _prepared, operationOrOptions) => {
      const attempt = harness.calls.filter((call) => call.startsWith("transactions")).length + 1;
      harness.calls.push(registrationScenario ? `transactions:${attempt}` : "transactions");
      if (registrationScenario === "root-retry") {
        if (attempt === 1) {
          throw new WalletFactorRegistrationError("Root registry transaction reverted", {
            commitmentTxHash: `0x${"aa".repeat(32)}`,
            rootTxHash: `0x${"bb".repeat(32)}`,
          });
        }
        return {
          commitmentTxHash: `0x${"aa".repeat(32)}`,
          rootTxHash: `0x${"cc".repeat(32)}`,
        };
      }
      return {};
    },
  };
  render(
    <Routes>
      <Route path="/" element={<LocationProbe />} />
      <Route path="/enroll" element={<EnrollWalletMfaPage services={services} setupToken={setupToken} />} />
      <Route path="/login" element={<LocationProbe />} />
    </Routes>,
    "/enroll"
  );
}

export function mountLogin(
  mode: "direct" | "password",
  abortDuringZkauth = false,
  pauseAt?: "authorize" | "proving"
) {
  const harness = state();
  const services: WalletLoginServices = {
    getProvider: () => harness.provider,
    authorize: async (provider, challengeId, onAbort, onOperation) => {
      harness.calls.push("authorize-login");
      harness.authorizedChallenge = challengeId;
      const operation = createWalletOperation(provider, ADDRESS, onAbort);
      onOperation(operation);
      if (pauseAt === "authorize") await new Promise<void>((resolve) => { harness.release = resolve; });
      return { provider, account: ADDRESS, walletProofToken: "login-proof", operation };
    },
    decrypt: async () => {
      harness.calls.push("decrypt");
      harness.decryptCount++;
      return { version: 1, walletAddress: ADDRESS, zkPassSecret: "1", zkAuth: { treeJson: "{}", root: "2", baseStep: 3 } };
    },
    buildZkpass: async () => {
      harness.calls.push("zkpass-proof");
      if (pauseAt === "proving") await new Promise<void>((resolve) => { harness.release = resolve; });
      return proof;
    },
    buildZkauth: async (walletState) => {
      harness.calls.push(`zkauth-proof:${walletState.timestep}:${walletState.nonce}`);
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

export function unmountAndRelease() {
  root?.unmount();
  root = null;
  window.__walletHarness?.release?.();
}

export function mountRegistration() {
  const harness = state();
  render(
    <Routes>
      <Route path="/" element={<RegisterPage services={{
        register: async () => ({
          user: { id: "user-1", email: "new@example.test", displayName: "New", roles: ["member"] },
          status: "requires_wallet_enrollment",
          setupToken: "setup-register",
        }),
      }} />} />
      <Route path="/enroll/wallet-mfa" element={<LocationProbe />} />
    </Routes>
  );
  return harness;
}

export function mountPasswordSetupLogin() {
  const harness = state();
  render(
    <Routes>
      <Route path="/" element={<LoginPage
        onLogin={() => { harness.loggedIn = true; }}
        authServices={{
          login: async () => ({ status: "requires_wallet_enrollment", setupToken: "setup-login" }),
        }}
      />} />
      <Route path="/enroll/wallet-mfa" element={<LocationProbe />} />
    </Routes>
  );
  return harness;
}

export function mountRecovery(failFirstRebind = false) {
  const harness = state();
  let rebindAttempts = 0;
  const services: RecoverWalletServices = {
    getProvider: () => harness.provider,
    recoveryStart: async (payload) => {
      harness.recoveryPayload = { ...payload };
      return { recoveryToken: "recovery-token", scope: "wallet:rebind" };
    },
    authorize: async (provider, recoveryToken, onAbort, onOperation) => {
      harness.calls.push(`authorize-rebind:${recoveryToken}`);
      const operation = createWalletOperation(provider, ADDRESS, onAbort);
      onOperation(operation);
      return { provider, account: ADDRESS, walletProofToken: `rebind-proof-${rebindAttempts + 1}`, operation };
    },
    recoveryRebind: async () => {
      rebindAttempts++;
      harness.calls.push(`rebind:${rebindAttempts}`);
      if (failFirstRebind && rebindAttempts === 1) throw { error: "Old wallet factors are still active on-chain" };
      return { status: "requires_enrollment", setupToken: "setup-recovery", walletAddress: ADDRESS };
    },
  };
  render(
    <Routes>
      <Route path="/" element={<RecoverWalletPage services={services} />} />
      <Route path="/enroll/wallet-mfa" element={<LocationProbe />} />
    </Routes>
  );
  return harness;
}

export function mountEnrollmentGuard(hasSetupContext: boolean, authenticated = false) {
  clearWalletSetupContext();
  if (hasSetupContext) setWalletSetupContext("setup-guard");
  render(<WalletEnrollmentRoute isAuthenticated={authenticated} />);
}

export function mountSecurity() {
  state();
  render(
    <Routes>
      <Route path="/" element={<SecurityPage />} />
      <Route path="/recover-wallet" element={<LocationProbe />} />
    </Routes>
  );
}
