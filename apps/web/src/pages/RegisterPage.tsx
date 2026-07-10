import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Lock, Mail, ShieldCheck, User } from "lucide-react";
import type { RegisterRequest, RegisterResponse } from "@blockchain-mfa/shared";
import { authApi } from "../api";
import { BrandPanel } from "../components/auth/BrandPanel";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { Input } from "../components/ui/Input";
import { LocaleToggle } from "../components/ui/LocaleToggle";
import { useI18n } from "../hooks/useI18n";
import { setWalletSetupContext } from "../wallet/setupContext";

export interface RegisterPageServices {
  register(data: RegisterRequest): Promise<RegisterResponse>;
}

const defaultServices: RegisterPageServices = { register: authApi.register };

export function RegisterPage({ services = defaultServices }: { services?: RegisterPageServices } = {}) {
  const navigate = useNavigate();
  const { t } = useI18n();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleRegister = async (event: React.FormEvent) => {
    event.preventDefault();
    setLoading(true);
    setError("");
    const submittedPassword = password;
    setPassword("");
    try {
      const result = await services.register({ email, password: submittedPassword, displayName });
      if (result.status !== "requires_wallet_enrollment" || !result.setupToken) {
        throw new Error("Wallet enrollment context was not returned");
      }
      setWalletSetupContext(result.setupToken);
      navigate("/enroll/wallet-mfa", { replace: true });
    } catch (cause) {
      setError((cause as { error?: string })?.error || (cause instanceof Error ? cause.message : t("register.failed")));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="relative flex min-h-screen">
      <BrandPanel title={t("register.brandTitle")} subtitle={t("register.brandSubtitle")} />
      <div className="flex w-full flex-col items-center justify-center bg-bg p-6 lg:w-1/2">
        <div className="w-full max-w-[420px]">
          <Card padding="lg" className="animate-fade-in">
            <div className="mb-8">
              <div className="mb-3 flex items-center gap-2 lg:hidden">
                <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-primary-500 to-accent-purple-600">
                  <ShieldCheck className="h-4 w-4 text-white" />
                </div>
                <span className="font-bold text-gradient">{t("common.appName")}</span>
              </div>
              <h2 className="text-subtitle text-text">{t("register.title")}</h2>
              <p className="mt-1 text-sm text-text-muted">{t("register.subtitle")}</p>
            </div>
            <form onSubmit={handleRegister} className="space-y-4">
              <Input label={t("register.displayName")} icon={User} value={displayName} onChange={(e) => setDisplayName(e.target.value)} required />
              <Input label={t("login.email")} type="email" icon={Mail} value={email} onChange={(e) => setEmail(e.target.value)} required />
              <Input label={t("login.password")} type="password" icon={Lock} value={password} onChange={(e) => setPassword(e.target.value)} required hint={t("register.passwordHint")} />
              {error && <p role="alert" className="text-sm text-danger-600">{error}</p>}
              <Button type="submit" loading={loading} size="lg" className="w-full">{t("register.submit")}</Button>
            </form>
            <p className="mt-6 text-center text-sm text-text-muted">
              {t("register.alreadyHaveAccount")} {" "}
              <button onClick={() => navigate("/login")} className="font-semibold text-primary-600 hover:underline dark:text-primary-400">{t("common.signIn")}</button>
            </p>
          </Card>
        </div>
      </div>
      <div className="absolute right-4 top-4 z-20"><LocaleToggle /></div>
    </div>
  );
}
