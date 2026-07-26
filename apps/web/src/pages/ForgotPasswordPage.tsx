import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { KeyRound, Lock, Mail } from "lucide-react";
import type { PasswordResetConfirmRequest, PasswordResetRequest, PasswordResetRequestResponse } from "@blockchain-mfa/shared";
import { passwordResetApi } from "../api";
import { BrandPanel } from "../components/auth/BrandPanel";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { Input } from "../components/ui/Input";
import { LocaleToggle } from "../components/ui/LocaleToggle";
import { useI18n } from "../hooks/useI18n";

export interface ForgotPasswordServices {
  request(data: PasswordResetRequest): Promise<PasswordResetRequestResponse>;
  confirm(data: PasswordResetConfirmRequest): Promise<{ status: "password_reset" }>;
}

const defaultServices: ForgotPasswordServices = passwordResetApi;

export function ForgotPasswordPage({ services = defaultServices }: { services?: ForgotPasswordServices } = {}) {
  const navigate = useNavigate();
  const { t } = useI18n();
  const [email, setEmail] = useState("");
  const [otp, setOtp] = useState("");
  const [password, setPassword] = useState("");
  const [requested, setRequested] = useState(false);
  const [completed, setCompleted] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const requestCode = async (event: React.FormEvent) => {
    event.preventDefault();
    setLoading(true);
    setError("");
    try {
      await services.request({ email });
      setRequested(true);
    } catch (cause) {
      setError((cause as { error?: string }).error || (cause instanceof Error ? cause.message : t("forgot.requestFailed")));
    } finally {
      setLoading(false);
    }
  };

  const resetPassword = async (event: React.FormEvent) => {
    event.preventDefault();
    setLoading(true);
    setError("");
    try {
      await services.confirm({ email, otp, password });
      setPassword("");
      setOtp("");
      setCompleted(true);
    } catch (cause) {
      setError((cause as { error?: string }).error || (cause instanceof Error ? cause.message : t("forgot.resetFailed")));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="relative flex min-h-screen">
      <BrandPanel title={t("forgot.brandTitle")} subtitle={t("forgot.brandSubtitle")} />
      <div className="flex w-full items-center justify-center bg-bg p-6 lg:w-1/2"><Card padding="lg" className="w-full max-w-[420px] animate-fade-in">
        <h1 className="text-subtitle text-text">{t("forgot.title")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("forgot.lead")}</p>
        {completed ? (
          <div className="mt-6 space-y-4"><p className="text-sm text-accent-green-600">{t("forgot.done")}</p><Button className="w-full" onClick={() => navigate("/login")}>{t("forgot.backToSignIn")}</Button></div>
        ) : !requested ? (
          <form className="mt-6 space-y-4" onSubmit={requestCode}>
            <Input label={t("login.email")} type="email" icon={Mail} autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} required />
            {error && <p role="alert" className="text-sm text-danger-600">{error}</p>}
            <Button type="submit" className="w-full" size="lg" loading={loading}>{t("forgot.request")}</Button>
          </form>
        ) : (
          <form className="mt-6 space-y-4" onSubmit={resetPassword}>
            <Input label={t("forgot.otp")} icon={KeyRound} inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={otp} onChange={(event) => setOtp(event.target.value.replace(/\D/g, "").slice(0, 6))} required />
            <Input label={t("forgot.newPassword")} type="password" icon={Lock} autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} required />
            {error && <p role="alert" className="text-sm text-danger-600">{error}</p>}
            <Button type="submit" className="w-full" size="lg" loading={loading}>{t("forgot.reset")}</Button>
          </form>
        )}
        <button className="mt-5 w-full text-center text-sm font-semibold text-primary-600 hover:underline" onClick={() => navigate("/login")}>{t("forgot.backToSignIn")}</button>
      </Card></div>
      <div className="absolute right-4 top-4 z-20"><LocaleToggle /></div>
    </div>
  );
}
