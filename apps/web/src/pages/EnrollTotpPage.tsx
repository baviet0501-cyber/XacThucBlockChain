import React, { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import {
  Smartphone,
  QrCode,
  CheckCircle2,
  ShieldAlert,
} from "lucide-react";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { Input } from "../components/ui/Input";
import { CopyButton } from "../components/ui/CopyButton";
import { toast } from "../components/ui/Toast";
import { factorApi } from "../api";
import { useI18n } from "../hooks/useI18n";

export function EnrollTotpPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const [step, setStep] = useState<"loading" | "blocked" | "enroll" | "confirm" | "done">("loading");
  const [qrCode, setQrCode] = useState("");
  const [factorId, setFactorId] = useState("");
  const [secret, setSecret] = useState("");
  const [token, setToken] = useState("");
  const [loading, setLoading] = useState(false);
  const [confirmLoading, setConfirmLoading] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);

  // Check whether an active TOTP factor already exists — block enrollment if so.
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const data = await factorApi.list();
        if (!active) return;
        const hasActiveTotp = data.factors.some(
          (f) => f.type === "totp" && f.status === "active"
        );
        setStep(hasActiveTotp ? "blocked" : "enroll");
      } catch {
        if (active) setStep("enroll");
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const handleEnroll = async () => {
    setLoading(true);
    try {
      const data = await factorApi.totpEnroll();
      setQrCode(data.qrCode);
      setSecret(data.secret);
      setFactorId(data.factorId);
      setStep("confirm");
    } catch (err: any) {
      if (err.code === "FACTOR_008") {
        setStep("blocked");
      } else {
        toast(err.error || t("enroll.totp.enrollFailed"), "error");
      }
    } finally {
      setLoading(false);
    }
  };

  const handleConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    setConfirmLoading(true);
    try {
      const data = await factorApi.totpConfirm({ factorId, token });
      setRecoveryCodes(data.recoveryCodes);
      setStep("done");
      toast(t("enroll.totp.activated"), "success");
    } catch (err: any) {
      toast(err.error || t("enroll.totp.confirmFailed"), "error");
    } finally {
      setConfirmLoading(false);
    }
  };

  if (step === "loading") {
    return (
      <div className="mx-auto max-w-2xl animate-fade-in">
        <Card padding="lg">
          <p className="text-center text-sm text-text-muted">{t("common.loading")}</p>
        </Card>
      </div>
    );
  }

  if (step === "blocked") {
    return (
      <div className="mx-auto max-w-2xl animate-fade-in">
        <Card padding="lg">
          <div className="text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-yellow-50 text-accent-yellow-600 dark:bg-accent-yellow-500/10 dark:text-accent-yellow-400">
              <ShieldAlert className="h-6 w-6" />
            </div>
            <h3 className="text-subtitle text-text">{t("enroll.totp.alreadyActive")}</h3>
            <p className="mt-1 text-sm text-text-muted">
              {t("enroll.totp.alreadyActiveDesc")}
            </p>
            <div className="mt-6">
              <Button onClick={() => navigate("/security")}>
                {t("enroll.totp.goToSecurity")}
              </Button>
            </div>
          </div>
        </Card>
      </div>
    );
  }

  if (step === "done") {
    return (
      <div className="mx-auto max-w-2xl animate-fade-in">
        <Card padding="lg" className="animate-fade-in">
          <div className="text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400">
              <CheckCircle2 className="h-6 w-6" />
            </div>
            <h3 className="text-subtitle text-text">{t("enroll.totp.activated")}</h3>
            <p className="mt-1 text-sm text-text-muted">
              {t("enroll.totp.activatedDesc")}
            </p>

            <div className="mt-6 rounded-xl border border-accent-yellow-200 bg-accent-yellow-50 p-4 text-left dark:border-accent-yellow-500/20 dark:bg-accent-yellow-500/10">
              <div className="mb-2 flex items-center justify-between">
                <p className="text-sm font-semibold text-accent-yellow-800 dark:text-accent-yellow-300">
                  {t("enroll.totp.recoveryCodes")}
                </p>
                <CopyButton value={recoveryCodes.join("\n")} label={t("ui.copyAll")} />
              </div>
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
          </div>
        </Card>
      </div>
    );
  }

  if (step === "confirm") {
    return (
      <div className="mx-auto max-w-2xl animate-fade-in">
        <Card padding="lg" className="animate-fade-in">
          <div className="mb-6 text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400">
              <QrCode className="h-6 w-6" />
            </div>
            <h3 className="text-subtitle text-text">{t("enroll.totp.scanQr")}</h3>
            <p className="mt-1 text-sm text-text-muted">
              {t("enroll.totp.scanQrDesc")}
            </p>
          </div>

          <div className="mb-6 flex justify-center">
            <img
              src={qrCode}
              alt="TOTP QR"
              className="h-48 w-48 rounded-xl border border-border-default bg-white p-3 shadow-sm"
            />
          </div>

          <div className="mb-6 rounded-lg border border-border-default bg-surface-card-hover p-3">
            <div className="mb-1 flex items-center justify-between">
              <p className="text-micro font-medium text-text-muted">{t("enroll.totp.secret")}</p>
              <CopyButton value={secret} />
            </div>
            <code className="block select-all rounded-lg bg-input-bg px-2.5 py-1.5 font-mono text-xs text-text">
              {secret}
            </code>
          </div>

          <form onSubmit={handleConfirm} className="space-y-4">
            <Input
              label={t("enroll.totp.verifyCode")}
              placeholder="000000"
              value={token}
              onChange={(e) =>
                setToken(e.target.value.replace(/\D/g, "").slice(0, 6))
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
              {t("enroll.totp.confirm")}
            </Button>
          </form>
        </Card>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8">
        <h1 className="text-title text-text">{t("enroll.title")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("enroll.subtitle")}</p>
      </div>
      <Card padding="lg" className="animate-fade-in">
        <div className="mb-6 text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400">
            <Smartphone className="h-6 w-6" />
          </div>
          <h3 className="text-subtitle text-text">{t("enroll.totp.googleAuth")}</h3>
          <p className="mt-1 text-sm text-text-muted">
            {t("enroll.totp.googleAuthDesc")}
          </p>
        </div>
        <Button
          onClick={handleEnroll}
          loading={loading}
          size="lg"
          className="w-full"
        >
          {t("enroll.totp.generate")}
        </Button>
      </Card>
    </div>
  );
}
