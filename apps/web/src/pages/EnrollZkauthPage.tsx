import React, { useState } from "react";
import {
  ShieldCheck,
  CheckCircle2,
} from "lucide-react";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { CodeBlock } from "../components/ui/CodeBlock";
import { CopyButton } from "../components/ui/CopyButton";
import { toast } from "../components/ui/Toast";
import { factorApi } from "../api";
import { useI18n } from "../hooks/useI18n";

export function EnrollZkauthPage() {
  const { t } = useI18n();
  const [step, setStep] = useState<"intro" | "confirm" | "done">("intro");
  const [merkleRoot, setMerkleRoot] = useState("");
  const [factorId, setFactorId] = useState("");
  const [totpSecret, setTotpSecret] = useState("");
  const [confirmToken, setConfirmToken] = useState("");
  const [loading, setLoading] = useState(false);

  const generateMerkle = async () => {
    setLoading(true);
    try {
      const { createZkAuthEnrollment } = await import("../zkp/zkauth");
      const result = createZkAuthEnrollment();
      setMerkleRoot(result.merkleRoot);
      setTotpSecret(result.totpSecret);

      localStorage.setItem("zkauth:tree", result.treeJson);
      localStorage.setItem("zkauth:root", result.merkleRoot);

      const data = await factorApi.zkauthEnroll({
        merkleRoot: result.merkleRoot,
        treeStorageUri: `local:${result.merkleRoot.slice(0, 16)}`,
        circuitVersion: "v1.0.0",
        chainId: 10,
      });
      setFactorId(data.factorId);
      setConfirmToken(data.confirmToken);
      setStep("confirm");
      toast(t("enroll.zkauth.generated"), "success");
    } catch (err: any) {
      toast(err.error || t("enroll.zkauth.genFailed"), "error");
    } finally {
      setLoading(false);
    }
  };

  const handleConfirm = async () => {
    if (!confirmToken) {
      toast(t("enroll.zkauth.enterTotp"), "error");
      return;
    }
    toast(t("enroll.zkauth.activated"), "success");
    setStep("done");
  };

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
            <div className="mt-4">
              <CodeBlock value={merkleRoot} label={t("enroll.zkauth.merkleRoot")} />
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
          <div className="space-y-4">
            <Button
              onClick={generateMerkle}
              loading={loading}
              size="lg"
              className="w-full"
            >
              {t("enroll.zkauth.generate")}
            </Button>
            {merkleRoot && (
              <div className="space-y-3">
                <CodeBlock value={totpSecret} label={t("enroll.zkauth.totpSecret")} />
                <CodeBlock value={merkleRoot} label={t("enroll.zkauth.merkleRoot")} />
                <p className="text-micro text-text-subtle">
                  {t("enroll.zkauth.openAuth")}
                </p>
              </div>
            )}
          </div>
        )}

        {step === "confirm" && (
          <div className="space-y-4">
            <div className="rounded-lg border border-accent-green-200 bg-accent-green-50 p-4 dark:border-accent-green-500/20 dark:bg-accent-green-500/10">
              <p className="mb-2 text-sm font-medium text-accent-green-800 dark:text-accent-green-300">
                {t("enroll.zkauth.totpUri")}
              </p>
              <div className="flex items-start justify-between gap-2">
                <code className="block select-all rounded-lg border border-accent-green-200 bg-white px-3 py-2 font-mono text-xs text-surface-800 dark:border-accent-green-500/20 dark:bg-surface-900 dark:text-surface-200">
                  otpauth://totp/zkAuth:{totpSecret}?secret={totpSecret}
                  &issuer=zkAuth
                </code>
                <CopyButton value={`otpauth://totp/zkAuth:${totpSecret}?secret=${totpSecret}&issuer=zkAuth`} />
              </div>
            </div>
            <div className="rounded-lg border border-border-default bg-surface-card-hover p-3">
              <p className="text-micro text-text-muted">
                {t("enroll.zkauth.confirmToken")}:{" "}
                <code className="rounded bg-input-bg px-2 py-0.5 font-mono text-xs">
                  {confirmToken}
                </code>
              </p>
            </div>
            <Button onClick={handleConfirm} size="lg" className="w-full">
              {t("enroll.zkauth.activate")}
            </Button>
          </div>
        )}
      </Card>
    </div>
  );
}
