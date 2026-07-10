import { useState, useEffect } from "react";
import { useNavigate } from "react-router-dom";
import {
  ShieldCheck,
  CheckCircle2,
} from "lucide-react";
import { Card } from "../components/ui/Card";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { CopyButton } from "../components/ui/CopyButton";
import { Input } from "../components/ui/Input";
import { CodeBlock } from "../components/ui/CodeBlock";
import { toast } from "../components/ui/Toast";
import { factorApi } from "../api";
import { useI18n } from "../hooks/useI18n";

export function EnrollZkauthPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const [step, setStep] = useState<"loading" | "blocked" | "intro" | "verify" | "done">("loading");
  const [otpauthUri, setOtpauthUri] = useState("");
  const [qrCode, setQrCode] = useState("");
  const [treeJson, setTreeJson] = useState("");
  const [merkleRoot, setMerkleRoot] = useState("");
  const [factorId, setFactorId] = useState("");
  const [confirmationNonce, setConfirmationNonce] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [localPassphrase, setLocalPassphrase] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [loading, setLoading] = useState(false);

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
      const { createZkAuthEnrollment, createQrDataUrl } = await import("../zkp/zkauth");
      const result = await createZkAuthEnrollment();
      const qrDataUrl = await createQrDataUrl(result.otpauthUri);
      const enrollment = await factorApi.zkauthEnroll({
        merkleRoot: result.merkleRoot,
        baseStep: result.baseStep,
        circuitVersion: "v1.0.0",
      });

      setOtpauthUri(result.otpauthUri);
      setQrCode(qrDataUrl);
      setTreeJson(result.treeJson);
      setMerkleRoot(result.merkleRoot);
      setFactorId(enrollment.factorId);
      setConfirmationNonce(enrollment.confirmationNonce);
      setStep("verify");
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

  const confirmEnrollment = async () => {
    if (!/^\d{6}$/.test(totpCode)) {
      toast(t("enroll.zkauth.enterTotp"), "error");
      return;
    }
    if (localPassphrase.length < 12) {
      toast(t("enroll.zkauth.enterPassphrase"), "error");
      return;
    }
    setLoading(true);
    try {
      const { generateZkAuthProofFromTree, storeZkAuthTree } = await import("../zkp/zkauth");
      const proofResult = await generateZkAuthProofFromTree(treeJson, totpCode, {
        merkleRoot,
        nonce: confirmationNonce,
        timestep: Math.floor(Date.now() / 30000),
      });
      if (!proofResult) {
        toast(t("enroll.zkauth.confirmFailed"), "error");
        return;
      }

      await storeZkAuthTree(treeJson, merkleRoot, localPassphrase);
      const confirmed = await factorApi.zkauthConfirm({
        factorId,
        timestep: proofResult.timestep,
        proof: proofResult.proof,
      });
      setRecoveryCodes(confirmed.recoveryCodes);
      setStep("done");
      toast(t("enroll.zkauth.activated"), "success");
    } catch (err: any) {
      toast(err.error || t("enroll.zkauth.confirmFailed"), "error");
    } finally {
      setLoading(false);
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

  if (step === "verify") {
    return (
      <div className="mx-auto max-w-2xl animate-fade-in">
        <Card padding="lg" className="animate-fade-in">
          <div className="text-center">
            <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400">
              <ShieldCheck className="h-6 w-6" />
            </div>
            <h3 className="text-subtitle text-text">{t("enroll.zkauth.generated")}</h3>
            <p className="mt-1 text-sm text-text-muted">
              {t("enroll.zkauth.confirmCode")}
            </p>
          </div>

          <div className="mt-6 space-y-4">
            <div className="flex justify-center">
              <img
                src={qrCode}
                alt="zkAuth TOTP QR"
                className="h-48 w-48 rounded-xl border border-border-default bg-white p-3 shadow-sm"
              />
            </div>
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
            <Input
              label={t("enroll.zkauth.confirmToken")}
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
              inputMode="numeric"
              maxLength={6}
              placeholder="123456"
            />
            <Input
              label={t("enroll.zkauth.localPassphrase")}
              type="password"
              value={localPassphrase}
              onChange={(e) => setLocalPassphrase(e.target.value)}
              placeholder={t("enroll.zkauth.localPassphrasePlaceholder")}
              hint={t("enroll.zkauth.localPassphraseHint")}
              minLength={12}
              autoComplete="new-password"
            />
            <Button
              onClick={confirmEnrollment}
              loading={loading}
              disabled={totpCode.length !== 6 || localPassphrase.length < 12}
              size="lg"
              className="w-full"
            >
              {t("enroll.zkauth.activate")}
            </Button>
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
          </div>

          {recoveryCodes.length > 0 && (
            <div className="mt-6">
              <CodeBlock
                value={recoveryCodes.join("\n")}
                label={t("enroll.zkauth.recoveryCodes")}
              />
            </div>
          )}

          <div className="mt-6 text-center">
            <Button onClick={() => navigate("/security")}>
              {t("common.back")}
            </Button>
          </div>
        </Card>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8">
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-title text-text">{t("enroll.zkauth.title")}</h1>
          <Badge variant="success" size="sm">{t("demo.badge.realProof")}</Badge>
          <Badge variant="neutral" size="sm">{t("demo.badge.stubDisabled")}</Badge>
        </div>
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
      </Card>
    </div>
  );
}
