import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { KeyRound, Lock, Mail, WalletCards } from "lucide-react";
import { walletMfaApi } from "../api";
import { BrandPanel } from "../components/auth/BrandPanel";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { Input } from "../components/ui/Input";
import { LocaleToggle } from "../components/ui/LocaleToggle";
import { authorizeWallet, injectedMetaMask, type WalletOperation } from "../wallet/mfaFlow";
import type { Eip1193Provider } from "../wallet/metamask";
import { setWalletSetupContext } from "../wallet/setupContext";

interface RecoveryCredentials {
  email: string;
  password: string;
  recoveryCode: string;
}

export interface RecoverWalletServices {
  getProvider(): Eip1193Provider;
  recoveryStart(data: RecoveryCredentials): Promise<{ recoveryToken: string; scope: "wallet:rebind" }>;
  authorize(
    provider: Eip1193Provider,
    recoveryToken: string,
    onAbort: (error: Error) => void,
    onOperation: (operation: WalletOperation) => void
  ): ReturnType<typeof authorizeWallet>;
  recoveryRebind(data: { recoveryToken: string; walletProofToken: string }): Promise<{
    status: "requires_enrollment";
    setupToken: string;
    walletAddress: string;
  }>;
}

const defaultServices: RecoverWalletServices = {
  getProvider: injectedMetaMask,
  recoveryStart: walletMfaApi.recoveryStart,
  authorize: (provider, recoveryToken, onAbort, onOperation) => authorizeWallet(provider, "rebind", {
    recoveryToken,
    onAbort,
    onOperation,
  }),
  recoveryRebind: walletMfaApi.recoveryRebind,
};

export function RecoverWalletPage({
  services = defaultServices,
  onRecoveryAuthorized,
}: {
  services?: RecoverWalletServices;
  onRecoveryAuthorized?: () => void | Promise<void>;
} = {}) {
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const [recoveryToken, setRecoveryToken] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [retrying, setRetrying] = useState(false);
  const operationRef = useRef<WalletOperation | null>(null);
  const mountedRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      operationRef.current?.dispose();
      operationRef.current = null;
    };
  }, []);

  const startRecovery = async (event: React.FormEvent) => {
    event.preventDefault();
    setLoading(true);
    setError("");
    const payload = { email, password, recoveryCode };
    setPassword("");
    setRecoveryCode("");
    try {
      const result = await services.recoveryStart(payload);
      if (result.scope !== "wallet:rebind") throw new Error("Invalid recovery scope");
      await onRecoveryAuthorized?.();
      setRecoveryToken(result.recoveryToken);
    } catch (cause) {
      setError((cause as { error?: string })?.error || (cause instanceof Error ? cause.message : "Recovery failed"));
    } finally {
      setLoading(false);
    }
  };

  const rebind = async () => {
    if (!recoveryToken) return;
    setLoading(true);
    setError("");
    let operation: WalletOperation | undefined;
    try {
      const provider = services.getProvider();
      const authorized = await services.authorize(
        provider,
        recoveryToken,
        (abortError) => setError(abortError.message),
        (createdOperation) => {
          if (!mountedRef.current) createdOperation.dispose();
          else operationRef.current = createdOperation;
        }
      );
      operation = authorized.operation;
      const result = await operation.run(() => services.recoveryRebind({
        recoveryToken,
        walletProofToken: authorized.walletProofToken,
      }));
      await operation.checkpoint();
      setWalletSetupContext(result.setupToken);
      setRecoveryToken("");
      navigate("/enroll/wallet-mfa", { replace: true });
    } catch (cause) {
      setRetrying(true);
      setError((cause as { error?: string })?.error || (cause instanceof Error ? cause.message : "Wallet rebind failed"));
    } finally {
      operation?.dispose();
      if (operationRef.current === operation) operationRef.current = null;
      setLoading(false);
    }
  };

  return (
    <div className="relative flex min-h-screen">
      <BrandPanel title="Recover wallet MFA" subtitle="Use one account recovery code, then bind a new MetaMask wallet." />
      <div className="flex w-full items-center justify-center bg-bg p-6 lg:w-1/2">
        <Card padding="lg" className="w-full max-w-[420px] animate-fade-in">
          <h1 className="mb-2 text-subtitle text-text">Recover wallet access</h1>
          <p className="mb-6 text-sm text-text-muted">Recovery never creates an application session. You must enroll and then sign in normally.</p>
          {error && <p role="alert" className="mb-4 text-sm text-danger-600">{error}</p>}
          {!recoveryToken ? (
            <form onSubmit={startRecovery} className="space-y-4">
              <Input label="Email" type="email" icon={Mail} value={email} onChange={(e) => setEmail(e.target.value)} required />
              <Input label="Password" type="password" icon={Lock} value={password} onChange={(e) => setPassword(e.target.value)} required />
              <Input label="Recovery code" icon={KeyRound} value={recoveryCode} onChange={(e) => setRecoveryCode(e.target.value)} required />
              <Button type="submit" loading={loading} className="w-full" size="lg">Verify recovery</Button>
            </form>
          ) : (
            <Button type="button" loading={loading} className="w-full" size="lg" onClick={rebind}>
              <WalletCards className="h-4 w-4" /> {retrying ? "Retry new wallet" : "Connect new wallet"}
            </Button>
          )}
          <button className="mt-5 w-full text-center text-sm font-semibold text-primary-600" onClick={() => navigate("/login")}>Back to sign in</button>
        </Card>
      </div>
      <div className="absolute right-4 top-4 z-20"><LocaleToggle /></div>
    </div>
  );
}
