import React, { useState } from "react";
import {
  Fingerprint,
  Key,
  Lock,
  Zap,
  CheckCircle2,
  ShieldCheck,
} from "lucide-react";
import { Card } from "../components/ui/Card";
import { Input } from "../components/ui/Input";
import { Button } from "../components/ui/Button";
import { Badge } from "../components/ui/Badge";
import { CodeBlock } from "../components/ui/CodeBlock";
import { CopyButton } from "../components/ui/CopyButton";
import { toast } from "../components/ui/Toast";
import { factorApi } from "../api";
import { deriveKey } from "../zkp";
import { useI18n } from "../hooks/useI18n";

export function EnrollZkpassPage() {
  const { t } = useI18n();
  const [uid, setUid] = useState("");
  const [commitment, setCommitment] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<{
    factorId: string;
    recoveryPhrase: string;
  } | null>(null);

  const generateCommitment = () => {
    const masterSecret = "zkpass-demo-secret";
    const privateKey = deriveKey(uid, masterSecret);

    const hashHex = Array.from(privateKey).reduce(
      (h, c) => ((h << 5) - h) + c.charCodeAt(0),
      0,
    );
    const commitmentHex =
      "0x" + Math.abs(hashHex).toString(16).padStart(64, "0");

    setCommitment(commitmentHex);
    setPublicKey(`0x${privateKey.slice(0, 40)}`);

    localStorage.setItem("zkpass:privateKey", privateKey);
    localStorage.setItem("zkpass:uid", uid);

    toast(t("zkpass.keysGenerated"), "success");
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!commitment || !publicKey) {
      toast(t("zkpass.genFirst"), "error");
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
      setResult({
        factorId: data.factorId,
        recoveryPhrase: data.recoveryPhrase,
      });
      toast(t("zkpass.enrolled"), "success");
    } catch (err: any) {
      toast(err.error || t("zkpass.enrollFailed"), "error");
    } finally {
      setLoading(false);
    }
  };

  const steps = [
    {
      num: 1,
      icon: Fingerprint,
      title: t("zkpass.step1.title"),
      desc: t("zkpass.step1.desc"),
    },
    {
      num: 2,
      icon: Key,
      title: t("zkpass.step2.title"),
      desc: t("zkpass.step2.desc"),
    },
    {
      num: 3,
      icon: Lock,
      title: t("zkpass.step3.title"),
      desc: t("zkpass.step3.desc"),
    },
    {
      num: 4,
      icon: Zap,
      title: t("zkpass.step4.title"),
      desc: t("zkpass.step4.desc"),
    },
  ];

  if (result) {
    return (
      <div className="mx-auto max-w-lg animate-fade-in">
        <Card padding="lg">
          <div className="mb-6 text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400">
              <CheckCircle2 className="h-6 w-6" />
            </div>
            <h2 className="text-subtitle text-text">{t("zkpass.enrolledTitle")}</h2>
            <p className="mt-1 text-sm text-text-muted">
              {t("zkpass.enrolledDesc")}
            </p>
          </div>

          <div className="mb-6 rounded-xl border border-accent-yellow-200 bg-accent-yellow-50 p-4 dark:border-accent-yellow-500/20 dark:bg-accent-yellow-500/10">
            <div className="mb-2 flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-accent-yellow-600 dark:text-accent-yellow-400" />
              <p className="text-sm font-semibold text-accent-yellow-800 dark:text-accent-yellow-300">
                {t("zkpass.saveRecovery")}
              </p>
            </div>
            <code className="block select-all rounded-lg border border-accent-yellow-200 bg-white px-4 py-3 text-center font-mono text-sm text-surface-800 dark:border-accent-yellow-500/20 dark:bg-surface-900 dark:text-surface-200">
              {result.recoveryPhrase}
            </code>
            <div className="mt-3 flex justify-center">
              <CopyButton value={result.recoveryPhrase} />
            </div>
            <p className="mt-2 text-micro text-accent-yellow-700 dark:text-accent-yellow-400/80">
              {t("zkpass.recoveryNote")}
            </p>
          </div>

          <CodeBlock value={result.factorId} label={t("zkpass.factorId")} />
        </Card>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-lg animate-fade-in">
      <div className="mb-8">
        <div className="mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-purple-50 text-accent-purple-600 dark:bg-accent-purple-500/10 dark:text-accent-purple-400">
          <Fingerprint className="h-6 w-6" />
        </div>
        <h1 className="text-title text-text">{t("zkpass.title")}</h1>
        <p className="mt-1 text-sm text-text-muted">
          {t("zkpass.subtitle")}
        </p>
      </div>

      {/* Step cards */}
      <div className="mb-8 grid grid-cols-2 gap-3">
        {steps.map((s) => {
          const Icon = s.icon;
          return (
            <div
              key={s.num}
              className="rounded-xl border border-border-default bg-surface-card p-4 transition-colors hover:border-border-strong hover:bg-surface-card-hover"
            >
              <div className="mb-2 flex items-center gap-2">
                <div className="flex h-6 w-6 items-center justify-center rounded-full bg-accent-purple-100 text-accent-purple-600 text-micro font-bold dark:bg-accent-purple-500/10 dark:text-accent-purple-400">
                  {s.num}
                </div>
                <Icon className="h-4 w-4 text-accent-purple-500" />
              </div>
              <p className="text-sm font-semibold text-text">{s.title}</p>
              <p className="mt-0.5 text-micro leading-relaxed text-text-muted">
                {s.desc}
              </p>
            </div>
          );
        })}
      </div>

      <Card padding="lg">
        <form onSubmit={handleSubmit} className="space-y-4">
          <Input
            label={t("zkpass.uid")}
            placeholder="yourname@domain"
            value={uid}
            onChange={(e) => setUid(e.target.value)}
            required
            hint={t("zkpass.uidHint")}
          />

          <Button
            type="button"
            variant="outline"
            onClick={generateCommitment}
            className="w-full"
          >
            <Key className="h-4 w-4" />
            {t("zkpass.generateKeys")}
          </Button>

          {commitment && (
            <div className="space-y-3 animate-fade-in">
              <CodeBlock value={commitment} label={t("zkpass.commitment")} />
              <CodeBlock value={publicKey} label={t("zkpass.publicKey")} />
              <div className="flex items-center gap-2">
                <Badge variant="success" dot>
                  {t("zkpass.ready")}
                </Badge>
              </div>
            </div>
          )}

          <Button
            type="submit"
            loading={loading}
            size="lg"
            className="w-full"
            disabled={!commitment}
          >
            {t("zkpass.submit")}
          </Button>
        </form>
      </Card>
    </div>
  );
}
