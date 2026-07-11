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

export interface ForgotPasswordServices {
  request(data: PasswordResetRequest): Promise<PasswordResetRequestResponse>;
  confirm(data: PasswordResetConfirmRequest): Promise<{ status: "password_reset" }>;
}

const defaultServices: ForgotPasswordServices = passwordResetApi;

export function ForgotPasswordPage({ services = defaultServices }: { services?: ForgotPasswordServices } = {}) {
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [otp, setOtp] = useState("");
  const [password, setPassword] = useState("");
  const [devOtp, setDevOtp] = useState<string | null>(null);
  const [requested, setRequested] = useState(false);
  const [completed, setCompleted] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const requestCode = async (event: React.FormEvent) => {
    event.preventDefault();
    setLoading(true);
    setError("");
    try {
      const result = await services.request({ email });
      setDevOtp(result.devOtp ?? null);
      setRequested(true);
    } catch (cause) {
      setError((cause as { error?: string }).error || (cause instanceof Error ? cause.message : "Unable to request a reset code"));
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
      setError((cause as { error?: string }).error || (cause instanceof Error ? cause.message : "Unable to reset password"));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="relative flex min-h-screen">
      <BrandPanel title="Reset your password" subtitle="Use the one-time reset code sent to your email. No wallet recovery is required." />
      <div className="flex w-full items-center justify-center bg-bg p-6 lg:w-1/2"><Card padding="lg" className="w-full max-w-[420px] animate-fade-in">
        <h1 className="text-subtitle text-text">Forgot password?</h1>
        <p className="mt-1 text-sm text-text-muted">Request a reset code, then choose a new password.</p>
        {completed ? (
          <div className="mt-6 space-y-4"><p className="text-sm text-accent-green-600">Password reset complete.</p><Button className="w-full" onClick={() => navigate("/login")}>Back to sign in</Button></div>
        ) : !requested ? (
          <form className="mt-6 space-y-4" onSubmit={requestCode}>
            <Input label="Email" type="email" icon={Mail} value={email} onChange={(event) => setEmail(event.target.value)} required />
            {error && <p role="alert" className="text-sm text-danger-600">{error}</p>}
            <Button type="submit" className="w-full" size="lg" loading={loading}>Request reset code</Button>
          </form>
        ) : (
          <form className="mt-6 space-y-4" onSubmit={resetPassword}>
            {devOtp && <p className="rounded-lg border border-accent-yellow-200 bg-accent-yellow-50 p-3 text-sm text-accent-yellow-800">Development OTP: {devOtp}</p>}
            <Input label="One-time password" icon={KeyRound} inputMode="numeric" maxLength={6} value={otp} onChange={(event) => setOtp(event.target.value.replace(/\D/g, "").slice(0, 6))} required />
            <Input label="New password" type="password" icon={Lock} value={password} onChange={(event) => setPassword(event.target.value)} required />
            {error && <p role="alert" className="text-sm text-danger-600">{error}</p>}
            <Button type="submit" className="w-full" size="lg" loading={loading}>Reset password</Button>
          </form>
        )}
        <button className="mt-5 w-full text-center text-sm font-semibold text-primary-600 hover:underline" onClick={() => navigate("/login")}>Back to sign in</button>
      </Card></div>
      <div className="absolute right-4 top-4 z-20"><LocaleToggle /></div>
    </div>
  );
}
