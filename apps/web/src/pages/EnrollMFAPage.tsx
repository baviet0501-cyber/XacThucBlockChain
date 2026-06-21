import React, { useState } from "react";
import {
  Smartphone,
  Fingerprint,
  ShieldCheck,
  QrCode,
  CheckCircle2,
} from "lucide-react";
import { Card } from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { Input } from "../components/ui/Input";
import { Badge } from "../components/ui/Badge";
import { CodeBlock } from "../components/ui/CodeBlock";
import { CopyButton } from "../components/ui/CopyButton";
import { toast } from "../components/ui/Toast";
import { factorApi } from "../api";
import { useI18n } from "../hooks/useI18n";
import { cn } from "../lib/cn";

type TabType = "totp" | "zkpass" | "zkauth";

export function EnrollMFAPage() {
  const { t } = useI18n();
  const [tab, setTab] = useState<TabType>("totp");

  const tabs: {
    id: TabType;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
  }[] = [
    { id: "totp", label: t("enroll.tab.totp"), icon: Smartphone },
    { id: "zkpass", label: t("enroll.tab.zkpass"), icon: Fingerprint },
    { id: "zkauth", label: t("enroll.tab.zkauth"), icon: ShieldCheck },
  ];

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8">
        <h1 className="text-title text-text">{t("enroll.title")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("enroll.subtitle")}</p>
      </div>

      {/* Segmented control */}
      <div className="mb-8 inline-flex rounded-xl border border-border-default bg-surface-card-hover p-1">
        {tabs.map((tItem) => {
          const Icon = tItem.icon;
          return (
            <button
              key={tItem.id}
              onClick={() => setTab(tItem.id)}
              className={cn(
                "relative flex items-center gap-2 rounded-lg px-4 py-2.5 text-sm font-medium transition-all duration-200",
                tab === tItem.id
                  ? "bg-surface-card text-text shadow-sm"
                  : "text-text-muted hover:text-text",
              )}
            >
              <Icon className="h-4 w-4" />
              {tItem.label}
            </button>
          );
        })}
      </div>

      {tab === "totp" && <TotpEnrollForm />}
      {tab === "zkpass" && <ZkPassEnrollForm />}
      {tab === "zkauth" && <ZkAuthEnrollForm />}
    </div>
  );
}

/* ---- TOTP Enrollment ---- */

function TotpEnrollForm() {
  const { t } = useI18n();
  const [step, setStep] = useState<"enroll" | "confirm" | "done">("enroll");
  const [qrCode, setQrCode] = useState("");
  const [factorId, setFactorId] = useState("");
  const [secret, setSecret] = useState("");
  const [token, setToken] = useState("");
  const [loading, setLoading] = useState(false);
  const [confirmLoading, setConfirmLoading] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);

  const handleEnroll = async () => {
    setLoading(true);
    try {
      const data = await factorApi.totpEnroll();
      setQrCode(data.qrCode);
      setSecret(data.secret);
      setFactorId(data.factorId);
      setStep("confirm");
    } catch (err: any) {
      toast(err.error || t("enroll.totp.enrollFailed"), "error");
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

  if (step === "done") {
    return (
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
    );
  }

  if (step === "confirm") {
    return (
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
    );
  }

  return (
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
  );
}

/* ---- ZKPass Enrollment ---- */

function ZkPassEnrollForm() {
  const { t } = useI18n();
  const [uid, setUid] = useState("");
  const [commitment, setCommitment] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [loading, setLoading] = useState(false);

  const generateKeys = () => {
    const hash = Array.from(
      { length: 64 },
      () => Math.floor(Math.random() * 16).toString(16),
    ).join("");
    setCommitment(`0x${hash}`);
    const pk = Array.from(
      { length: 40 },
      () => Math.floor(Math.random() * 16).toString(16),
    ).join("");
    setPublicKey(`0x${pk}`);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!commitment) {
      toast(t("enroll.zkpass.genKeysFirst"), "error");
      return;
    }
    setLoading(true);
    try {
      const data = await factorApi.zkpassEnroll({
        uid,
        commitment,
        publicKey,
        circuitVersion: "v1.0.0",
      });
      toast(`${t("zkpass.enrolled")} ${data.recoveryPhrase}`, "success");
    } catch (err: any) {
      toast(err.error || t("enroll.zkpass.enrollFailed"), "error");
    } finally {
      setLoading(false);
    }
  };

  return (
    <Card padding="lg" className="animate-fade-in">
      <div className="mb-6 text-center">
        <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-purple-50 text-accent-purple-600 dark:bg-accent-purple-500/10 dark:text-accent-purple-400">
          <Fingerprint className="h-6 w-6" />
        </div>
        <h3 className="text-subtitle text-text">{t("enroll.zkpass.title")}</h3>
        <p className="mt-1 text-sm text-text-muted">{t("enroll.zkpass.desc")}</p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        <Input
          label={t("enroll.zkpass.uid")}
          placeholder="yourname@domain"
          value={uid}
          onChange={(e) => setUid(e.target.value)}
          required
          hint={t("enroll.zkpass.uidHint")}
        />
        <Button
          type="button"
          variant="outline"
          onClick={generateKeys}
          className="w-full"
        >
          {t("enroll.zkpass.generateKeys")}
        </Button>
        {commitment && (
          <div className="space-y-3 animate-fade-in">
            <CodeBlock value={commitment} label={t("enroll.zkpass.commitment")} />
            <CodeBlock value={publicKey} label={t("enroll.zkpass.publicKey")} />
            <Badge variant="success" size="sm">
              {t("enroll.zkpass.ready")}
            </Badge>
          </div>
        )}
        <Button
          type="submit"
          loading={loading}
          size="lg"
          className="w-full"
          disabled={!commitment}
        >
          {t("enroll.zkpass.submit")}
        </Button>
      </form>
    </Card>
  );
}

/* ---- zkAuth Enrollment ---- */

function ZkAuthEnrollForm() {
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
    );
  }

  return (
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
  );
}
