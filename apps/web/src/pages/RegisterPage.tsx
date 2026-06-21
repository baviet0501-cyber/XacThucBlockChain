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
import { LocaleToggle } from "../components/ui/LocaleToggle";
import { authApi, factorApi } from "../api";
import { CopyButton } from "../components/ui/CopyButton";
import { useI18n } from "../hooks/useI18n";

interface RegisterPageProps {
  onLogin: (accessToken: string, refreshToken: string) => void;
}

export function RegisterPage({ onLogin }: RegisterPageProps) {
  const navigate = useNavigate();
  const { t, locale } = useI18n();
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
      setError(err.error || t("register.failed"));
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
      toast(t("register.mfaEnabled"), "success");
    } catch (err: any) {
      toast(err.error || t("register.confirmFailed"), "error");
    } finally {
      setConfirmLoading(false);
    }
  };

  const isVi = locale === "vi";

  return (
    <div className="relative flex min-h-screen">
      <BrandPanel
        title={t("register.brandTitle")}
        subtitle={t("register.brandSubtitle")}
      />
      <div className="flex w-full flex-col items-center justify-center bg-bg p-6 lg:w-1/2">
        <div className="w-full max-w-[420px]">
          {step === "qr" && (
            <Card padding="lg" className="animate-fade-in">
              <button
                onClick={() => setStep("form")}
                className="mb-6 flex items-center gap-1.5 text-sm font-medium text-text-subtle hover:text-text"
              >
                <ArrowLeft className="h-4 w-4" /> {t("common.back")}
              </button>
              <div className="mb-6 text-center">
                <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400">
                  <Smartphone className="h-6 w-6" />
                </div>
                <h2 className="text-subtitle text-text">
                  {t("register.setupAuth")}
                </h2>
                <p className="mt-1 text-sm text-text-muted">
                  {t("register.scanQr")}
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
                  {t("register.manualSecret")}
                </p>
                <code className="block select-all rounded border border-border-default bg-input-bg px-3 py-2 text-center font-mono text-sm text-text">
                  {secret}
                </code>
              </div>

              <form onSubmit={handleConfirm} className="space-y-4">
                <Input
                  label={t("register.enterCode")}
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
                  {t("register.confirmMfa")}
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
                  {t("register.complete")}
                </h2>
                <p className="mt-1 text-sm text-text-muted">
                  {t("register.accountSecured")}
                </p>
              </div>

              <div className="mb-6 rounded-xl border border-accent-yellow-200 bg-accent-yellow-50 p-4 dark:border-accent-yellow-500/20 dark:bg-accent-yellow-500/10">
                <div className="mb-2 flex items-center justify-between">
                  <p className="text-sm font-semibold text-accent-yellow-800 dark:text-accent-yellow-300">
                    {t("register.saveCodes")}
                  </p>
                  <CopyButton
                    value={recoveryCodes.join("\n")}
                    label="Copy all"
                  />
                </div>
                <p className="mb-3 text-micro text-accent-yellow-700 dark:text-accent-yellow-400/80">
                  {t("register.codesNote")}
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
                {t("register.goToSignIn")}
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
                  <span className="font-bold text-gradient">{t("common.appName")}</span>
                </div>
                <h2 className="text-subtitle text-text">{t("register.title")}</h2>
                <p className="mt-1 text-sm text-text-muted">
                  {t("register.subtitle")}
                </p>
              </div>

              <form onSubmit={handleRegister} className="space-y-4">
                <Input
                  label={t("register.displayName")}
                  icon={User}
                  placeholder={t("register.namePlaceholder")}
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  required
                />
                <Input
                  label={t("login.email")}
                  type="email"
                  icon={Mail}
                  placeholder="you@example.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
                <Input
                  label={t("login.password")}
                  type="password"
                  icon={Lock}
                  placeholder="••••••••"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  hint={t("register.passwordHint")}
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
                  {t("register.submit")}
                </Button>
              </form>

              <p className="mt-6 text-center text-sm text-text-muted">
                {t("register.alreadyHaveAccount")}{" "}
                <button
                  onClick={() => navigate("/login")}
                  className="font-semibold text-primary-600 hover:underline dark:text-primary-400"
                >
                  {t("common.signIn")}
                </button>
              </p>
            </Card>
          )}
        </div>
      </div>
      {/* Floating locale toggle — auth screens have no Topbar */}
      <div className="absolute right-4 top-4 z-20 flex items-center gap-2">
        <LocaleToggle />
      </div>
    </div>
  );
}
