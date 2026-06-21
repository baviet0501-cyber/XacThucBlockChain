import React, { useRef, useState } from "react";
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
} from "lucide-react";
import { Card } from "../components/ui/Card";
import { Input } from "../components/ui/Input";
import { Button } from "../components/ui/Button";
import { toast } from "../components/ui/Toast";
import { BrandPanel } from "../components/auth/BrandPanel";
import { LocaleToggle } from "../components/ui/LocaleToggle";
import { useI18n } from "../hooks/useI18n";
import { authApi } from "../api";
import type { FactorInfo } from "@blockchain-mfa/shared";
import { cn } from "../lib/cn";

interface LoginPageProps {
  onLogin: (accessToken: string, refreshToken: string) => void;
}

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

export function LoginPage({ onLogin }: LoginPageProps) {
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
  const [zkpassInput, setZkpassInput] = useState("");
  const [showZkpass, setShowZkpass] = useState(false);
  const [selectedFactor, setSelectedFactor] = useState<string>("");
  const [mfaLoading, setMfaLoading] = useState(false);
  const [selectedFactorType, setSelectedFactorType] = useState<string>("");

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError("");

    try {
      const result = await authApi.login({ email, password });

      if (result.status === "requires_mfa") {
        setChallengeId(result.challengeId);
        setFactors(result.factors);
        setSelectedFactor(result.factors[0]?.id || "");
        setSelectedFactorType(result.factors[0]?.type || "");
        setLoading(false);
      } else if (result.status === "authenticated") {
        onLogin(result.accessToken, result.refreshToken);
        toast(t("login.success"), "success");
        navigate("/");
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

    try {
      let merkleProof: any = undefined;
      let proofData: any = undefined;
      let token = mfaToken;

      if (selectedFactorType === "zk_totp") {
        const { generateMerkleProofFromTree } = await import("../zkp/zkauth");
        const treeJson = localStorage.getItem("zkauth:tree");
        if (treeJson) {
          merkleProof = await generateMerkleProofFromTree(treeJson, mfaToken);
          if (!merkleProof) {
            toast(t("login.verifyFailed"), "error");
            setMfaLoading(false);
            return;
          }
        }
      } else if (selectedFactorType === "zk_passwordless") {
        // UID is fixed to the account email; derive the key from the passphrase.
        const { deriveKey } = await import("../zkp");
        if (zkpassInput.length < 8) {
          toast(t("login.verifyFailed"), "error");
          setMfaLoading(false);
          return;
        }
        const privateKey = await deriveKey(email, zkpassInput);
        const { generateZKPassProof } = await import("../zkp");
        // The challenge nonce is minted server-side; fetch it before proving.
        const challengeRes = await fetch(`/v1/zkpass/challenge`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ uid: email, challengeId }),
        });
        if (!challengeRes.ok) {
          toast(t("login.verifyFailed"), "error");
          setMfaLoading(false);
          return;
        }
        const { nonce } = await challengeRes.json();
        proofData = await generateZKPassProof(email, nonce, privateKey);
        // token is unused for zk_passwordless but the schema requires the field.
        token = "zkpass";
      }

      const result = await authApi.verifyChallenge({
        challengeId: challengeId!,
        factorId: selectedFactor,
        token,
        proofData,
        merkleProof,
      });

      onLogin(result.accessToken, result.refreshToken);
      toast(t("login.authSuccess"), "success");
      navigate("/");
    } catch (err: any) {
      toast(err.error || t("login.verifyFailed"), "error");
    } finally {
      setMfaLoading(false);
    }
  };

  // ---- MFA verify view ----
  if (challengeId) {
    return (
      <AuthShell>
        <Card padding="lg" className="animate-fade-in">
          <button
            onClick={() => {
              setChallengeId(null);
              setMfaToken("");
              setZkpassInput("");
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
              {selectedFactorType === "zk_passwordless"
                ? t("login.zkpassEnter")
                : t("login.enterCode")}
            </p>
          </div>

          <form onSubmit={handleMfaVerify} className="space-y-5">
            {factors.length > 1 && (
              <div>
                <label className="mb-1.5 block text-caption font-medium text-text">
                  {t("login.authMethod")}
                </label>
                <select
                  value={selectedFactor}
                  onChange={(e) => {
                    setSelectedFactor(e.target.value);
                    const f = factors.find((f) => f.id === e.target.value);
                    if (f) setSelectedFactorType(f.type);
                  }}
                  className="h-11 w-full rounded-lg border border-border-default bg-input-bg px-3.5 text-sm text-text transition-all shadow-xs focus:border-transparent focus:outline-none focus:ring-2 focus:ring-ring hover:border-border-strong"
                >
                  {factors.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.label || f.type} ({f.type})
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div>
              <label className="mb-2 block text-caption font-medium text-text">
                {selectedFactorType === "zk_passwordless"
                  ? t("login.zkpassEnter")
                  : t("login.verifyCode")}
              </label>
              {selectedFactorType === "zk_passwordless" ? (
                <Input
                  type={showZkpass ? "text" : "password"}
                  icon={Fingerprint}
                  placeholder={t("login.zkpassPlaceholder")}
                  value={zkpassInput}
                  onChange={(e) => setZkpassInput(e.target.value)}
                  required
                  autoFocus
                  trailingIcon={
                    <button
                      type="button"
                      onClick={() => setShowZkpass((s) => !s)}
                      className="rounded p-1 text-text-subtle hover:text-text"
                      tabIndex={-1}
                    >
                      {showZkpass ? (
                        <EyeOff className="h-4 w-4" />
                      ) : (
                        <Eye className="h-4 w-4" />
                      )}
                    </button>
                  }
                />
              ) : (
                <OtpInput value={mfaToken} onChange={setMfaToken} />
              )}
            </div>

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
            {selectedFactorType === "zk_passwordless"
              ? t("login.zkpassHint")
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

        <div className="mt-5 rounded-xl border border-border-default bg-surface-card-hover p-4">
          <p className="mb-2 text-micro font-semibold uppercase tracking-wider text-text-subtle">
            {t("login.demoAccounts")}
          </p>
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 rounded-lg bg-surface-card px-3 py-2">
              <code className="text-xs font-mono text-text">
                demo@example.com
              </code>
              <span className="text-text-subtle">·</span>
              <code className="text-xs font-mono text-text-muted">
                DemoPass123!
              </code>
            </div>
            <div className="flex items-center gap-2 rounded-lg bg-surface-card px-3 py-2">
              <code className="text-xs font-mono text-text">
                alice@example.com
              </code>
              <span className="text-text-subtle">·</span>
              <code className="text-xs font-mono text-text-muted">
                DemoPass123!
              </code>
            </div>
          </div>
        </div>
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
