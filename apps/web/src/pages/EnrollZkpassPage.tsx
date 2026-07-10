import React, { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import {
  Fingerprint,
  Key,
  Lock,
  Zap,
  CheckCircle2,
  AlertTriangle,
} from "lucide-react";
import { Card } from "../components/ui/Card";
import { Input } from "../components/ui/Input";
import { Button } from "../components/ui/Button";
import { Badge } from "../components/ui/Badge";
import { CodeBlock } from "../components/ui/CodeBlock";
import { toast } from "../components/ui/Toast";
import { factorApi } from "../api";
import { useI18n } from "../hooks/useI18n";

interface EnrollZkpassPageProps {
  userEmail?: string;
}

export function EnrollZkpassPage({ userEmail }: EnrollZkpassPageProps) {
  const { t } = useI18n();
  const navigate = useNavigate();
  // UID is fixed to the account email — it acts as the PBKDF2 salt.
  const uid = (userEmail ?? "").trim().toLowerCase();
  const [step, setStep] = useState<"loading" | "blocked" | "enroll" | "done">("loading");
  const [passphrase, setPassphrase] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [commitment, setCommitment] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<{ factorId: string } | null>(null);

  // Check whether an active ZKPass factor already exists — block enrollment if so.
  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const data = await factorApi.list();
        if (!active) return;
        const hasActive = data.factors.some(
          (f) => f.type === "zk_passwordless" && f.status === "active"
        );
        setStep(hasActive ? "blocked" : "enroll");
      } catch {
        if (active) setStep("enroll");
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const canDerive = uid.length >= 3 && passphrase.length >= 8;
  const zkpassRealProofs = import.meta.env.VITE_ZKPASS_REAL_PROOFS === "true";

  const deriveAndShowCommitment = async () => {
    if (!canDerive) {
      toast(t("zkpass.genFirst"), "error");
      return;
    }
    setLoading(true);
    try {
      const { deriveKey, computeCommitment } = await import("../zkp");
      // Key is re-derived from (email, passphrase) — never stored anywhere.
      const privateKey = await deriveKey(uid, passphrase);
      const c = await computeCommitment(privateKey, uid);
      setCommitment(c);
      toast(t("zkpass.keysGenerated"), "success");
    } catch {
      toast(t("zkpass.genFirst"), "error");
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!commitment) {
      toast(t("zkpass.genFirst"), "error");
      return;
    }
    setLoading(true);
    try {
      const data = await factorApi.zkpassEnroll({
        uid,
        commitment,
        circuitVersion: "v1.0.0",
      });
      setResult({ factorId: data.factorId });
      setStep("done");
      toast(t("zkpass.enrolled"), "success");
    } catch (err: any) {
      if (err.code === "FACTOR_008") {
        setStep("blocked");
      } else {
        toast(err.error || t("zkpass.enrollFailed"), "error");
      }
    } finally {
      setLoading(false);
    }
  };

  const steps = [
    { num: 1, icon: Fingerprint, title: t("zkpass.step1.title"), desc: t("zkpass.step1.desc") },
    { num: 2, icon: Key, title: t("zkpass.step2.title"), desc: t("zkpass.step2.desc") },
    { num: 3, icon: Lock, title: t("zkpass.step3.title"), desc: t("zkpass.step3.desc") },
    { num: 4, icon: Zap, title: t("zkpass.step4.title"), desc: t("zkpass.step4.desc") },
  ];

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
            <h3 className="text-subtitle text-text">{t("enroll.zkpass.alreadyActive")}</h3>
            <p className="mt-1 text-sm text-text-muted">
              {t("enroll.zkpass.alreadyActiveDesc")}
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

  if (step === "done" || result) {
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

          <div className="mb-6 flex items-start gap-2 rounded-xl border border-accent-yellow-200 bg-accent-yellow-50 p-4 dark:border-accent-yellow-500/20 dark:bg-accent-yellow-500/10">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-accent-yellow-600 dark:text-accent-yellow-400" />
            <p className="text-micro leading-relaxed text-accent-yellow-700 dark:text-accent-yellow-400/80">
              {t("zkpass.saveKeysWarning")}
            </p>
          </div>

          {result && <CodeBlock value={result.factorId} label={t("zkpass.factorId")} />}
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
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-title text-text">{t("zkpass.title")}</h1>
          <Badge variant={zkpassRealProofs ? "success" : "warning"} size="sm">
            {zkpassRealProofs ? t("demo.badge.zkpassRealProof") : t("demo.badge.zkpassSimulatedProof")}
          </Badge>
          {zkpassRealProofs && <Badge variant="neutral" size="sm">{t("demo.badge.zkpassStubDisabled")}</Badge>}
        </div>
        <p className="mt-1 text-sm text-text-muted">{t("zkpass.subtitle")}</p>
      </div>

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
              <p className="mt-0.5 text-micro leading-relaxed text-text-muted">{s.desc}</p>
            </div>
          );
        })}
      </div>

      <Card padding="lg">
        <form onSubmit={handleSubmit} className="space-y-4">
          <Input
            label={t("zkpass.uid")}
            value={uid}
            disabled
            hint={t("zkpass.uidHint")}
            onChange={() => {}}
          />

          <Input
            label={t("zkpass.passphrase")}
            type={showPass ? "text" : "password"}
            placeholder={t("zkpass.passphrasePlaceholder")}
            value={passphrase}
            onChange={(e) => setPassphrase(e.target.value)}
            required
            hint={t("zkpass.passphraseHint")}
            trailingIcon={
              <button
                type="button"
                onClick={() => setShowPass((s) => !s)}
                className="rounded p-1 text-text-subtle hover:text-text"
                tabIndex={-1}
              >
                {showPass ? "🙈" : "👁"}
              </button>
            }
          />

          <Button
            type="button"
            variant="outline"
            onClick={deriveAndShowCommitment}
            className="w-full"
            disabled={!canDerive || loading}
          >
            <Key className="h-4 w-4" />
            {t("zkpass.generateKeys")}
          </Button>

          {commitment && (
            <div className="space-y-3 animate-fade-in">
              <CodeBlock value={commitment} label={t("zkpass.commitment")} />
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
