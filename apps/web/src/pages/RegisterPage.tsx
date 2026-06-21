import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  User,
  Mail,
  Lock,
  Smartphone,
  CheckCircle2,
  ShieldCheck,
  ArrowLeft,
} from "lucide-react";
import { Card } from "../components/ui/Card";
import { Input } from "../components/ui/Input";
import { Button } from "../components/ui/Button";
import { toast } from "../components/ui/Toast";
import { BrandPanel } from "../components/auth/BrandPanel";
import { authApi, factorApi } from "../api";
import { CopyButton } from "../components/ui/CopyButton";

interface RegisterPageProps {
  onLogin: (accessToken: string, refreshToken: string) => void;
}

export function RegisterPage({ onLogin }: RegisterPageProps) {
  const navigate = useNavigate();
  const [step, setStep] = useState<"form" | "qr" | "confirm" | "done">("form");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const [qrCode, setQrCode] = useState("");
  const [secret, setSecret] = useState("");
  const [factorId, setFactorId] = useState("");
  const [confirmToken, setConfirmToken] = useState("");
  const [confirmLoading, setConfirmLoading] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError("");

    try {
      const result = await authApi.register({ email, password, displayName });

      // Store tokens issued by the server so subsequent authenticated
      // requests (the TOTP confirm call below) carry a valid access token.
      // Previously register returned no token → /factors/totp/confirm hit
      // authGuard → 401 → the confirm button appeared to do nothing.
      if (result.accessToken && result.refreshToken) {
        localStorage.setItem("accessToken", result.accessToken);
        localStorage.setItem("refreshToken", result.refreshToken);
        onLogin(result.accessToken, result.refreshToken);
      }

      if (result.totpEnrollment) {
        setQrCode(result.totpEnrollment.qrCode);
        setSecret(result.totpEnrollment.secret);
        setFactorId(result.totpEnrollment.factorId);
        setStep("qr");
      }
    } catch (err: any) {
      setError(err.error || "Registration failed");
    } finally {
      setLoading(false);
    }
  };

  const handleConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    setConfirmLoading(true);
    try {
      const result = await factorApi.totpConfirm({
        factorId,
        token: confirmToken,
      });
      setRecoveryCodes(result.recoveryCodes);
      setStep("done");
      toast("MFA enabled successfully!", "success");
    } catch (err: any) {
      toast(err.error || "Confirmation failed", "error");
    } finally {
      setConfirmLoading(false);
    }
  };

  return (
    <div className="flex min-h-screen">
      <BrandPanel
        title="Create your secure account"
        subtitle="Sign up in seconds, then protect it with multi-factor authentication backed by zero-knowledge proofs."
      />
      <div className="flex w-full flex-col items-center justify-center bg-bg p-6 lg:w-1/2">
        <div className="w-full max-w-[420px]">
          {step === "qr" && (
            <Card padding="lg" className="animate-fade-in">
              <button
                onClick={() => setStep("form")}
                className="mb-6 flex items-center gap-1.5 text-sm font-medium text-text-subtle hover:text-text"
              >
                <ArrowLeft className="h-4 w-4" /> Back
              </button>
              <div className="mb-6 text-center">
                <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400">
                  <Smartphone className="h-6 w-6" />
                </div>
                <h2 className="text-subtitle text-text">
                  Set up Google Authenticator
                </h2>
                <p className="mt-1 text-sm text-text-muted">
                  Scan this QR code with your authenticator app
                </p>
              </div>

              <div className="mb-6 flex justify-center">
                <img
                  src={qrCode}
                  alt="TOTP QR Code"
                  className="h-48 w-48 rounded-xl border border-border-default bg-white p-3 shadow-sm"
                />
              </div>

              <div className="mb-6 rounded-lg border border-border-default bg-surface-card-hover p-3">
                <p className="mb-2 text-micro font-medium text-text-muted">
                  Or enter this secret manually:
                </p>
                <code className="block select-all rounded border border-border-default bg-input-bg px-3 py-2 text-center font-mono text-sm text-text">
                  {secret}
                </code>
              </div>

              <form onSubmit={handleConfirm} className="space-y-4">
                <Input
                  label="Enter the 6-digit code from the app"
                  placeholder="000000"
                  value={confirmToken}
                  onChange={(e) =>
                    setConfirmToken(
                      e.target.value.replace(/\D/g, "").slice(0, 6),
                    )
                  }
                  maxLength={6}
                  autoFocus
                />
                <Button
                  type="submit"
                  loading={confirmLoading}
                  size="lg"
                  className="w-full"
                >
                  Confirm & activate MFA
                </Button>
              </form>
            </Card>
          )}

          {step === "done" && (
            <Card padding="lg" className="animate-fade-in">
              <div className="mb-6 text-center">
                <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400">
                  <CheckCircle2 className="h-6 w-6" />
                </div>
                <h2 className="text-subtitle text-text">
                  Registration complete!
                </h2>
                <p className="mt-1 text-sm text-text-muted">
                  Your account is secured with MFA
                </p>
              </div>

              <div className="mb-6 rounded-xl border border-accent-yellow-200 bg-accent-yellow-50 p-4 dark:border-accent-yellow-500/20 dark:bg-accent-yellow-500/10">
                <div className="mb-2 flex items-center justify-between">
                  <p className="text-sm font-semibold text-accent-yellow-800 dark:text-accent-yellow-300">
                    Save these recovery codes
                  </p>
                  <CopyButton
                    value={recoveryCodes.join("\n")}
                    label="Copy all"
                  />
                </div>
                <p className="mb-3 text-micro text-accent-yellow-700 dark:text-accent-yellow-400/80">
                  Each code can only be used once. Store them securely.
                </p>
                <div className="grid grid-cols-2 gap-2">
                  {recoveryCodes.map((code, i) => (
                    <code
                      key={i}
                      className="rounded-lg border border-accent-yellow-200 bg-white px-2 py-1.5 text-center font-mono text-xs text-surface-800 dark:border-accent-yellow-500/20 dark:bg-surface-900 dark:text-surface-200"
                    >
                      {code}
                    </code>
                  ))}
                </div>
              </div>

              <Button
                size="lg"
                className="w-full"
                onClick={() => navigate("/login")}
              >
                Go to sign in
              </Button>
            </Card>
          )}

          {step === "form" && (
            <Card padding="lg" className="animate-fade-in">
              <div className="mb-8">
                <div className="mb-3 flex items-center gap-2 lg:hidden">
                  <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-primary-500 to-accent-purple-600">
                    <ShieldCheck className="h-4 w-4 text-white" />
                  </div>
                  <span className="font-bold text-gradient">BlockMFA</span>
                </div>
                <h2 className="text-subtitle text-text">Create account</h2>
                <p className="mt-1 text-sm text-text-muted">
                  Register with email and password
                </p>
              </div>

              <form onSubmit={handleRegister} className="space-y-4">
                <Input
                  label="Display name"
                  icon={User}
                  placeholder="Nguyen Van A"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  required
                />
                <Input
                  label="Email"
                  type="email"
                  icon={Mail}
                  placeholder="you@example.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
                <Input
                  label="Password"
                  type="password"
                  icon={Lock}
                  placeholder="••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  hint="At least 8 characters with uppercase, lowercase, and number"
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
                  Register & set up MFA
                </Button>
              </form>

              <p className="mt-6 text-center text-sm text-text-muted">
                Already have an account?{" "}
                <button
                  onClick={() => navigate("/login")}
                  className="font-semibold text-primary-600 hover:underline dark:text-primary-400"
                >
                  Sign in
                </button>
              </p>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
