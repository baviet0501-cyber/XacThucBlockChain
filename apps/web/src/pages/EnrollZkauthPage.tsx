import React, { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import {
  ShieldCheck,
  CheckCircle2,
  QrCode,
} from "lucide-react";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { Input } from "../components/ui/Input";
import { CopyButton } from "../components/ui/CopyButton";
import { toast } from "../components/ui/Toast";
import { factorApi } from "../api";
import { useI18n } from "../hooks/useI18n";

export function EnrollZkauthPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const [step, setStep] = useState<"loading" | "blocked" | "intro" | "confirm" | "done">("loading");
  const [otpauthUri, setOtpauthUri] = useState("");
  const [qrCode, setQrCode] = useState("");
  const [factorId, setFactorId] = useState("");
  const [token, setToken] = useState("");
  const [loading, setLoading] = useState(false);
  const [confirmLoading, setConfirmLoading] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);

  // Check whether an active zkAuth factor already exists — block enrollment if so.
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const data = await factorApi.list();
        if (!active) return;
        const hasActive = data.factors.some(
          (f) => f.type === "zk_totp" && f.status === "active"
        );
        setStep(hasActive ? "blocked" : "intro");
      } catch {
        if (active) setStep("intro");
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const generateMerkle = async () => {
    setLoading(true);
    try {
      const { createZkAuthEnrollment } = await import("../zkp/zkauth");
      const result = await createZkAuthEnrollment();

      // Persist the tree so the login flow can later build a Merkle proof.
      localStorage.setItem("zkauth:tree", result.treeJson);
      localStorage.setItem("zkauth:root", result.merkleRoot);

      const data = await factorApi.zkauthEnroll({
        merkleRoot: result.merkleRoot,
        treeStorageUri: `local:${result.merkleRoot.slice(0, 16)}`,
        circuitVersion: "v1.0.0",
        totpSecret: result.totpSecret,
        otpauthUri: result.otpauthUri,
        chainId: 10,
      });
      setFactorId(data.factorId);
      setOtpauthUri(data.otpauthUri);
      setQrCode(data.qrCode);
      setStep("confirm");
      toast(t("enroll.zkauth.generated"), "success");
    } catch (err: any) {
      if (err.code === "FACTOR_008") {
        setStep("blocked");
      } else {
        toast(err.error || t("enroll.zkauth.genFailed"), "error");
      }
    } finally {
      setLoading(false);
    }
  };

  const handleConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    if (token.length !== 6) {
      toast(t("enroll.zkauth.enterTotp"), "error");
      return;
    }
    setConfirmLoading(true);
    try {
      const data = await factorApi.zkauthConfirm({ factorId, token });
      setRecoveryCodes(data.recoveryCodes);
      setStep("done");
      toast(t("enroll.zkauth.activated"), "success");
    } catch (err: any) {
      toast(err.error || t("enroll.zkauth.confirmFailed"), "error");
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
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400">
              <CheckCircle2 className="h-6 w-6" />
            </div>
            <h3 className="text-subtitle text-text">{t("enroll.zkauth.alreadyActive")}</h3>
            <p className="mt-1 text-sm text-text-muted">
              {t("enroll.zkauth.alreadyActiveDesc")}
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
            <h3 className="text-subtitle text-text">{t("enroll.zkauth.activated")}</h3>
            <p className="mt-1 text-sm text-text-muted">
              {t("enroll.zkauth.activatedDesc")}
            </p>

            <div className="mt-6 rounded-xl border border-accent-yellow-200 bg-accent-yellow-50 p-4 text-left dark:border-accent-yellow-500/20 dark:bg-accent-yellow-500/10">
              <div className="mb-2 flex items-center justify-between">
                <p className="text-sm font-semibold text-accent-yellow-800 dark:text-accent-yellow-300">
                  {t("enroll.zkauth.recoveryCodes")}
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

            <div className="mt-6">
              <Button onClick={() => navigate("/security")}>
                {t("common.back")}
              </Button>
            </div>
          </div>
        </Card>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8">
        <h1 className="text-title text-text">{t("enroll.zkauth.title")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("enroll.zkauth.desc")}</p>
      </div>

      <Card padding="lg" className="animate-fade-in">
        <div className="mb-6 text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <h3 className="text-subtitle text-text">{t("enroll.zkauth.title")}</h3>
          <p className="mt-1 text-sm text-text-muted">{t("enroll.zkauth.desc")}</p>
        </div>

        <div className="mb-4 rounded-lg border border-primary-200 bg-primary-50 p-4 text-sm text-primary-700 dark:border-primary-500/20 dark:bg-primary-500/10 dark:text-primary-300">
          {t("enroll.zkauth.how")}
        </div>

        {step === "intro" && (
          <Button
            onClick={generateMerkle}
            loading={loading}
            size="lg"
            className="w-full"
          >
            {t("enroll.zkauth.generate")}
          </Button>
        )}

        {step === "confirm" && (
          <div className="space-y-4">
            <div className="mb-2 text-center">
              <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400">
                <QrCode className="h-6 w-6" />
              </div>
              <h3 className="text-subtitle text-text">{t("enroll.totp.scanQr")}</h3>
              <p className="mt-1 text-sm text-text-muted">
                {t("enroll.totp.scanQrDesc")}
              </p>
            </div>

            {qrCode && (
              <div className="mb-2 flex justify-center">
                <img
                  src={qrCode}
                  alt="zkAuth TOTP QR"
                  className="h-48 w-48 rounded-xl border border-border-default bg-white p-3 shadow-sm"
                />
              </div>
            )}

            <div className="rounded-lg border border-border-default bg-surface-card-hover p-3">
              <div className="mb-1 flex items-center justify-between">
                <p className="text-micro font-medium text-text-muted">{t("enroll.zkauth.scanUri")}</p>
                <CopyButton value={otpauthUri} />
              </div>
              <code className="block select-all overflow-x-auto rounded-lg bg-input-bg px-2.5 py-1.5 font-mono text-xs text-text">
                {otpauthUri}
              </code>
              <p className="mt-2 text-micro text-text-muted">
                {t("enroll.zkauth.scanUriDesc")}
              </p>
            </div>

            <form onSubmit={handleConfirm} className="space-y-4">
              <p className="text-sm text-text-muted">{t("enroll.zkauth.confirmCode")}</p>
              <Input
                label={t("login.verifyCode")}
                placeholder="000000"
                value={token}
                onChange={(e) => setToken(e.target.value.replace(/\D/g, "").slice(0, 6))}
                maxLength={6}
                autoFocus
              />
              <Button
                type="submit"
                loading={confirmLoading}
                size="lg"
                className="w-full"
              >
                {t("enroll.zkauth.activate")}
              </Button>
            </form>
          </div>
        )}
      </Card>
    </div>
  );
}
