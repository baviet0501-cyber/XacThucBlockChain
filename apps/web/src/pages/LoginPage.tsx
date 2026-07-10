import React, { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  Mail,
  Lock,
  ShieldCheck,
  ArrowLeft,
  Eye,
  EyeOff,
  KeyRound,
  Fingerprint,
  Smartphone,
  Activity,
  Check,
  WalletCards,
} from "lucide-react";
import { Card } from "../components/ui/Card";
import { Input } from "../components/ui/Input";
import { Button } from "../components/ui/Button";
import { toast } from "../components/ui/Toast";
import { BrandPanel } from "../components/auth/BrandPanel";
import { LocaleToggle } from "../components/ui/LocaleToggle";
import { useI18n } from "../hooks/useI18n";
import { authApi, walletMfaApi } from "../api";
import type { FactorInfo } from "@blockchain-mfa/shared";
import type { LoginRequest, LoginResponse, WalletMfaStartResponse, ZkProofData } from "@blockchain-mfa/shared";
import { cn } from "../lib/cn";
import { authorizeWallet, injectedMetaMask, type WalletOperation } from "../wallet/mfaFlow";
import { decryptCredentialBundle, type CredentialBundleV1 } from "../wallet/credentialBundle";
import type { Eip1193Provider } from "../wallet/metamask";
import { setWalletSetupContext } from "../wallet/setupContext";

interface LoginPageProps {
  onLogin: (accessToken: string, user: import("@blockchain-mfa/shared").PublicUser) => void;
  walletServices?: WalletLoginServices;
  authServices?: { login(data: LoginRequest): Promise<LoginResponse> };
}

interface WalletLoginState {
  provider: Eip1193Provider;
  operation: WalletOperation;
  account: string;
  flowId: string;
  bundle: CredentialBundleV1;
  timestep: number;
  nonce: string;
  merkleRoot: string;
}

export interface WalletLoginServices {
  getProvider(): Eip1193Provider;
  authorize(
    provider: Eip1193Provider,
    mfaChallengeId: string | undefined,
    onAbort: (error: Error) => void,
    onOperation: (operation: WalletOperation) => void
  ): ReturnType<typeof authorizeWallet>;
  decrypt(provider: Eip1193Provider, account: string, ciphertext: string): Promise<CredentialBundleV1>;
  buildZkpass(flow: WalletMfaStartResponse, bundle: CredentialBundleV1, operation: WalletOperation): Promise<ZkProofData>;
  buildZkauth(state: WalletLoginState, totp: string, operation: WalletOperation): Promise<ZkProofData | null>;
}

const defaultWalletServices: WalletLoginServices = {
  getProvider: injectedMetaMask,
  authorize: (provider, mfaChallengeId, onAbort, onOperation) => authorizeWallet(
    provider,
    "login",
    { mfaChallengeId, onAbort, onOperation }
  ),
  decrypt: decryptCredentialBundle,
  async buildZkpass(flow, bundle, operation) {
    const zkpModule = await import("../zkp");
    await operation.checkpoint();
    const proof = await zkpModule.generateRealZKPassProof(flow.zkpass.uid, flow.zkpass.nonce, bundle.zkPassSecret);
    await operation.checkpoint();
    return proof;
  },
  async buildZkauth(state, totp, operation) {
    const zkauthModule = await import("../zkp/zkauth");
    await operation.checkpoint();
    const result = await zkauthModule.generateZkAuthProofFromTree(state.bundle.zkAuth.treeJson, totp, {
      merkleRoot: state.merkleRoot,
      nonce: state.nonce,
      timestep: state.timestep,
    });
    await operation.checkpoint();
    return result?.proof ?? null;
  },
};

/** 6-box OTP input that auto-advances. */
function OtpInput({
  value,
  onChange,
}: {
  value: string;
  onChange: (v: string) => void;
}) {
  const refs = useRef<(HTMLInputElement | null)[]>([]);
  const digits = Array.from({ length: 6 }, (_, i) => value[i] || "");

  const setDigit = (i: number, d: string) => {
    const clean = d.replace(/\D/g, "");
    const arr = digits.slice();
    arr[i] = clean.slice(-1);
    onChange(arr.join(""));
    if (clean && i < 5) refs.current[i + 1]?.focus();
  };

  return (
    <div className="flex justify-center gap-3">
      {digits.map((d, i) => (
        <input
          key={i}
          ref={(el) => {
            refs.current[i] = el;
          }}
          type="text"
          inputMode="numeric"
          maxLength={1}
          value={d}
          autoFocus={i === 0}
          onChange={(e) => setDigit(i, e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Backspace" && !digits[i] && i > 0) {
              refs.current[i - 1]?.focus();
            }
          }}
          className={cn(
            "h-14 w-14 rounded-xl border bg-input-bg text-center text-xl font-semibold text-text transition-all shadow-xs",
            "focus:border-transparent focus:outline-none focus:ring-2 focus:ring-ring",
            d
              ? "border-primary-500 dark:border-primary-400"
              : "border-border-default hover:border-border-strong",
          )}
        />
      ))}
    </div>
  );
}

/** Factor → icon component, mirroring SecurityPage so the chooser feels native. */
function factorIcon(type: string) {
  switch (type) {
    case "totp":
      return Smartphone;
    case "zk_passwordless":
      return Fingerprint;
    case "zk_totp":
      return Activity;
    default:
      return ShieldCheck;
  }
}

/** Factor → icon tile color classes. */
function factorColor(type: string) {
  switch (type) {
    case "totp":
      return "bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400";
    case "zk_passwordless":
      return "bg-accent-purple-50 text-accent-purple-600 dark:bg-accent-purple-500/10 dark:text-accent-purple-400";
    case "zk_totp":
      return "bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400";
    default:
      return "bg-surface-100 text-surface-600 dark:bg-surface-800 dark:text-surface-300";
  }
}

/** Factor → localized name key. */
function factorNameKey(type: string) {
  switch (type) {
    case "totp":
      return "login.factorName.totp" as const;
    case "zk_passwordless":
      return "login.factorName.zk_passwordless" as const;
    case "zk_totp":
      return "login.factorName.zk_totp" as const;
    default:
      return "login.factorName.totp" as const;
  }
}

/** Factor → localized description key. */
function factorDescKey(type: string) {
  switch (type) {
    case "totp":
      return "login.factorDesc.totp" as const;
    case "zk_passwordless":
      return "login.factorDesc.zk_passwordless" as const;
    case "zk_totp":
      return "login.factorDesc.zk_totp" as const;
    default:
      return "login.factorDesc.totp" as const;
  }
}

export function LoginPage({ onLogin, walletServices = defaultWalletServices, authServices = authApi }: LoginPageProps) {
  const navigate = useNavigate();
  const { t } = useI18n();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  // MFA state
  const [challengeId, setChallengeId] = useState<string | null>(null);
  const [factors, setFactors] = useState<FactorInfo[]>([]);
  const [mfaToken, setMfaToken] = useState("");
  const [selectedFactor, setSelectedFactor] = useState<string>("");
  const [mfaLoading, setMfaLoading] = useState(false);
  const [selectedFactorType, setSelectedFactorType] = useState<string>("");
  const [mfaError, setMfaError] = useState("");
  const [walletLogin, setWalletLogin] = useState<WalletLoginState | null>(null);
  const [walletTotp, setWalletTotp] = useState("");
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

  useEffect(() => {
    if (!walletLogin) return;
    return () => walletLogin.operation.dispose();
  }, [walletLogin]);

  const handleWalletStart = async (mfaChallengeId?: string) => {
    setLoading(true);
    setError("");
    setMfaError("");
    let operation: WalletOperation | undefined;
    let retained = false;
    try {
      const provider = walletServices.getProvider();
      const authorized = await walletServices.authorize(provider, mfaChallengeId, (abortError) => {
          setWalletLogin(null);
          setWalletTotp("");
          if (mfaChallengeId) setMfaError(abortError.message); else setError(abortError.message);
      }, (createdOperation) => {
        if (!mountedRef.current) createdOperation.dispose();
        else operationRef.current = createdOperation;
      });
      operation = authorized.operation;
      const flow = await operation.run(() => walletMfaApi.start({ walletProofToken: authorized.walletProofToken }));
      const bundle = await operation.run(() => walletServices.decrypt(provider, authorized.account, flow.encryptedBundle));
      const proof = await operation.run(() => walletServices.buildZkpass(flow, bundle, operation!));
      const zkauthChallenge = await operation.run(() => walletMfaApi.verifyZkpass({ flowId: flow.flowId, proof }));
      await operation.checkpoint();
      setWalletLogin({
        provider,
        operation,
        account: authorized.account,
        flowId: flow.flowId,
        bundle,
        timestep: zkauthChallenge.timestep,
        nonce: zkauthChallenge.nonce,
        merkleRoot: zkauthChallenge.merkleRoot,
      });
      retained = true;
    } catch (cause) {
      const message = (cause as { error?: string })?.error || (cause instanceof Error ? cause.message : t("login.walletFailed"));
      if (mfaChallengeId) setMfaError(message); else setError(message);
    } finally {
      if (!retained) {
        operation?.dispose();
        if (operationRef.current === operation) operationRef.current = null;
      }
      setLoading(false);
    }
  };

  const handleWalletTotp = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!walletLogin || !/^\d{6}$/.test(walletTotp)) return;
    setMfaLoading(true);
    setMfaError("");
    let succeeded = false;
    const operation = walletLogin.operation;
    try {
      const proof = await operation.run(() => walletServices.buildZkauth(walletLogin, walletTotp, operation));
      if (!proof) throw new Error(t("login.walletInvalidTotp"));
      const authenticated = await operation.run(() => walletMfaApi.verifyZkauth({
        flowId: walletLogin.flowId,
        proof,
      }));
      await operation.checkpoint();
      onLogin(authenticated.accessToken, authenticated.user);
      await operation.checkpoint();
      navigate("/");
      succeeded = true;
    } catch (cause) {
      setMfaError((cause as { error?: string })?.error || (cause instanceof Error ? cause.message : t("login.walletFailed")));
    } finally {
      operation.dispose();
      if (operationRef.current === operation) operationRef.current = null;
      if (!succeeded) setWalletLogin(null);
      setMfaLoading(false);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError("");

    const submittedPassword = password;
    setPassword("");
    try {
      const result = await authServices.login({ email, password: submittedPassword });

      if (result.status === "requires_mfa") {
          setChallengeId(result.challengeId);
          setFactors(result.factors);
          setSelectedFactor(result.factors[0]?.id || "");
          setSelectedFactorType(result.factors[0]?.type || "");
          setMfaError("");
          setLoading(false);
      } else if (result.status === "authenticated") {
        onLogin(result.accessToken, result.user);
        toast(t("login.success"), "success");
        navigate("/");
      } else if (result.status === "requires_wallet_enrollment") {
        setWalletSetupContext(result.setupToken);
        navigate("/enroll/wallet-mfa", { replace: true });
      }
    } catch (err: any) {
      setError(err.error || t("login.loginFailed"));
    } finally {
      setLoading(false);
    }
  };

  const handleMfaVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    setMfaLoading(true);
    setMfaError("");

    try {
      let token = mfaToken;

      if (selectedFactorType === "zk_totp" || selectedFactorType === "zk_passwordless") {
        await handleWalletStart(challengeId!);
        return;
      }

      const result = await authApi.verifyChallenge({
        challengeId: challengeId!,
        factorId: selectedFactor,
        token,
      });

      onLogin(result.accessToken, result.user);
      toast(t("login.authSuccess"), "success");
      navigate("/");
    } catch (err: any) {
      toast(err.error || t("login.verifyFailed"), "error");
    } finally {
      setMfaLoading(false);
    }
  };

  if (walletLogin) {
    return (
      <AuthShell>
        <Card padding="lg" className="animate-fade-in">
          <div className="mb-6 text-center">
            <WalletCards className="mx-auto mb-3 h-10 w-10 text-primary-500" />
            <h2 className="text-subtitle text-text">{t("login.walletTotpTitle")}</h2>
            <p className="mt-1 text-sm text-text-muted">{t("login.walletTotpDesc")}</p>
          </div>
          {mfaError && <p role="alert" className="mb-4 text-sm text-danger-600">{mfaError}</p>}
          <form onSubmit={handleWalletTotp} className="space-y-5">
            <OtpInput value={walletTotp} onChange={setWalletTotp} />
            <Button type="submit" loading={mfaLoading} disabled={walletTotp.length !== 6} className="w-full" size="lg">
              {t("login.verifySignIn")}
            </Button>
          </form>
        </Card>
      </AuthShell>
    );
  }

  // ---- MFA verify view ----
  if (challengeId) {
    return (
      <AuthShell>
        <Card padding="lg" className="animate-fade-in">
          <button
            onClick={() => {
              setChallengeId(null);
              setMfaToken("");
            }}
            className="mb-6 flex items-center gap-1.5 text-sm font-medium text-text-subtle transition-colors hover:text-text"
          >
            <ArrowLeft className="h-4 w-4" /> {t("common.back")}
          </button>

          <div className="mb-6 text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <h2 className="text-subtitle text-text">{t("login.twoFactor")}</h2>
            <p className="mt-1 text-sm text-text-muted">
              {t(factorDescKey(selectedFactorType))}
            </p>
          </div>

          <Button
            type="button"
            variant="outline"
            className="mb-5 w-full"
            loading={loading}
            onClick={() => handleWalletStart(challengeId)}
          >
            <WalletCards className="h-4 w-4" /> {t("login.walletContinue")}
          </Button>

          <form onSubmit={handleMfaVerify} className="space-y-5">
            {factors.length > 1 ? (
              <div>
                <label className="mb-1.5 block text-caption font-medium text-text">
                  {t("login.chooseMethod")}
                </label>
                <div className="space-y-2">
                  {factors.map((f) => {
                    const selected = f.id === selectedFactor;
                    const Icon = factorIcon(f.type);
                    return (
                      <button
                        key={f.id}
                        type="button"
                          onClick={() => {
                            setSelectedFactor(f.id);
                            setSelectedFactorType(f.type);
                            setMfaError("");
                            setMfaToken("");
                          }}
                        aria-pressed={selected}
                        className={cn(
                          "group flex w-full items-center gap-3 rounded-xl border p-3 text-left transition-all duration-150",
                          selected
                            ? "border-primary-500 bg-primary-50/60 ring-2 ring-ring/40 dark:border-primary-400 dark:bg-primary-500/10"
                            : "border-border-default bg-surface-card-hover hover:border-border-strong hover:bg-surface-card-active",
                        )}
                      >
                        <span
                          className={cn(
                            "flex h-10 w-10 shrink-0 items-center justify-center rounded-lg",
                            factorColor(f.type),
                          )}
                        >
                          <Icon className="h-5 w-5" />
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="block text-sm font-semibold text-text">
                            {t(factorNameKey(f.type))}
                          </span>
                          <span className="block truncate text-caption text-text-muted">
                            {t(factorDescKey(f.type))}
                          </span>
                        </span>
                        <span
                          className={cn(
                            "flex h-5 w-5 shrink-0 items-center justify-center rounded-full border transition-all",
                            selected
                              ? "border-primary-500 bg-primary-500 text-white dark:border-primary-400 dark:bg-primary-400"
                              : "border-border-strong text-transparent group-hover:border-primary-400",
                          )}
                        >
                          <Check className="h-3 w-3" />
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            ) : (
              <div className="flex items-center gap-3 rounded-xl border border-border-default bg-surface-card-hover p-3">
                <span
                  className={cn(
                    "flex h-10 w-10 shrink-0 items-center justify-center rounded-lg",
                    factorColor(selectedFactorType),
                  )}
                >
                  {(() => {
                    const Icon = factorIcon(selectedFactorType);
                    return <Icon className="h-5 w-5" />;
                  })()}
                </span>
                <div className="min-w-0">
                  <p className="text-sm font-semibold text-text">
                    {t(factorNameKey(selectedFactorType))}
                  </p>
                  <p className="truncate text-caption text-text-muted">
                    {t(factorDescKey(selectedFactorType))}
                  </p>
                </div>
              </div>
            )}

            <div>
              <label className="mb-2 block text-caption font-medium text-text">
                {t("login.verifyCode")}
              </label>
              {selectedFactorType === "zk_passwordless" || selectedFactorType === "zk_totp" ? (
                <p className="rounded-lg border border-primary-200 bg-primary-50 p-3 text-sm text-primary-700 dark:border-primary-500/20 dark:bg-primary-500/10 dark:text-primary-300">
                  {t("login.walletRequired")}
                </p>
              ) : (
                <OtpInput value={mfaToken} onChange={setMfaToken} />
              )}
            </div>

            {mfaError && (
              <div className="rounded-lg border border-accent-yellow-200 bg-accent-yellow-50 px-3.5 py-2.5 text-sm text-accent-yellow-800 dark:border-accent-yellow-500/20 dark:bg-accent-yellow-500/10 dark:text-accent-yellow-300">
                {mfaError}
              </div>
            )}

            <Button
              type="submit"
              loading={mfaLoading}
              size="lg"
              className="w-full"
            >
              {t("login.verifySignIn")}
            </Button>
          </form>

          <p className="mt-5 flex items-center justify-center gap-1.5 text-center text-micro text-text-subtle">
            {selectedFactorType === "zk_passwordless" ? (
              <Fingerprint className="h-3.5 w-3.5" />
            ) : (
              <KeyRound className="h-3.5 w-3.5" />
            )}
            {selectedFactorType === "zk_passwordless" || selectedFactorType === "zk_totp"
              ? t("login.walletRequired")
              : t("login.openAuthApp")}
          </p>
        </Card>
      </AuthShell>
    );
  }

  // ---- Credentials view ----
  return (
    <AuthShell>
      <Card padding="lg" className="animate-fade-in">
        <div className="mb-8">
          <h2 className="text-subtitle text-text">{t("login.welcome")}</h2>
          <p className="mt-1 text-sm text-text-muted">
            {t("login.subtitle")}
          </p>
        </div>

        <form onSubmit={handleLogin} className="space-y-4">
          <Input
            label={t("login.email")}
            type="email"
            icon={Mail}
            placeholder={t("login.emailPlaceholder")}
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />

          <Input
            label={t("login.password")}
            type={showPassword ? "text" : "password"}
            icon={Lock}
            placeholder="••••••••"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
            trailingIcon={
              <button
                type="button"
                onClick={() => setShowPassword((s) => !s)}
                className="rounded p-1 text-text-subtle hover:text-text"
                tabIndex={-1}
              >
                {showPassword ? (
                  <EyeOff className="h-4 w-4" />
                ) : (
                  <Eye className="h-4 w-4" />
                )}
              </button>
            }
          />

          {error && (
            <div className="rounded-lg border border-accent-red-200 bg-accent-red-50 px-3.5 py-2.5 text-sm text-accent-red-700 dark:border-accent-red-500/20 dark:bg-accent-red-500/10 dark:text-accent-red-400">
              {error}
            </div>
          )}

          <Button
            type="submit"
            loading={loading}
            size="lg"
            className="w-full"
          >
            {t("login.signIn")}
          </Button>
          <Button
            type="button"
            variant="outline"
            size="lg"
            className="w-full"
            loading={loading}
            onClick={() => handleWalletStart()}
          >
            <WalletCards className="h-4 w-4" /> {t("login.walletDirect")}
          </Button>
        </form>

        <p className="mt-6 text-center text-sm text-text-muted">
          {t("login.noAccount")}{" "}
          <button
            onClick={() => navigate("/register")}
            className="font-semibold text-primary-600 hover:underline dark:text-primary-400"
          >
            {t("login.createOne")}
          </button>
        </p>
        <p className="mt-3 text-center text-sm">
          <button onClick={() => navigate("/recover-wallet")} className="font-semibold text-primary-600 hover:underline dark:text-primary-400">
            Recover a lost wallet
          </button>
        </p>
      </Card>
    </AuthShell>
  );
}

/** Two-column auth layout */
function AuthShell({ children }: { children: React.ReactNode }) {
  const { locale } = useI18n();
  const isVi = locale === "vi";
  return (
    <div className="relative flex min-h-screen">
      <BrandPanel
        title={
          isVi
            ? "Xác thực không mật khẩu, bảo mật cao"
            : "Secure, passwordless authentication"
        }
        subtitle={
          isVi
            ? "BlockMFA kết hợp xác thực nhiều lớp với zero-knowledge proofs và nhật ký kiểm tra on-chain."
            : "BlockMFA combines multi-factor auth with zero-knowledge proofs and an on-chain audit trail."
        }
      />
      <div className="flex w-full flex-col items-center justify-center bg-bg p-6 lg:w-1/2">
        <div className="w-full max-w-[420px]">{children}</div>
      </div>
      {/* Floating controls: locale toggle, top-right corner.
          Auth screens have no Topbar, so the toggle lives here. */}
      <div className="absolute right-4 top-4 z-20 flex items-center gap-2">
        <LocaleToggle />
      </div>
    </div>
  );
}
