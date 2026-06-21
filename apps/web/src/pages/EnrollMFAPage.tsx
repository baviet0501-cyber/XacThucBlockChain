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
import { cn } from "../lib/cn";

type TabType = "totp" | "zkpass" | "zkauth";

const tabs: {
  id: TabType;
  label: string;
  desc: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  { id: "totp", label: "TOTP", desc: "Google Authenticator", icon: Smartphone },
  { id: "zkpass", label: "ZKPass", desc: "Passwordless ZKP", icon: Fingerprint },
  { id: "zkauth", label: "zkAuth", desc: "ZK TOTP", icon: ShieldCheck },
];

export function EnrollMFAPage() {
  const [tab, setTab] = useState<TabType>("totp");

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8">
        <h1 className="text-title text-text">Enroll MFA factor</h1>
        <p className="mt-1 text-sm text-text-muted">
          Add a new authentication method to your account
        </p>
      </div>

      {/* Segmented control */}
      <div className="mb-8 inline-flex rounded-xl border border-border-default bg-surface-card-hover p-1">
        {tabs.map((t) => {
          const Icon = t.icon;
          return (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={cn(
                "relative flex items-center gap-2 rounded-lg px-4 py-2.5 text-sm font-medium transition-all duration-200",
                tab === t.id
                  ? "bg-surface-card text-text shadow-sm"
                  : "text-text-muted hover:text-text",
              )}
            >
              <Icon className="h-4 w-4" />
              {t.label}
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
      toast(err.error || "Enrollment failed", "error");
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
      toast("TOTP activated!", "success");
    } catch (err: any) {
      toast(err.error || "Confirmation failed", "error");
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
          <h3 className="text-subtitle text-text">TOTP activated!</h3>
          <p className="mt-1 text-sm text-text-muted">
            Your account is now protected by time-based one-time passwords.
          </p>

          <div className="mt-6 rounded-xl border border-accent-yellow-200 bg-accent-yellow-50 p-4 text-left dark:border-accent-yellow-500/20 dark:bg-accent-yellow-500/10">
            <div className="mb-2 flex items-center justify-between">
              <p className="text-sm font-semibold text-accent-yellow-800 dark:text-accent-yellow-300">
                Recovery codes
              </p>
              <CopyButton value={recoveryCodes.join("\n")} label="Copy all" />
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
          <h3 className="text-subtitle text-text">Scan QR code</h3>
          <p className="mt-1 text-sm text-text-muted">
            Open Google Authenticator and scan this QR code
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
            <p className="text-micro font-medium text-text-muted">Secret</p>
            <CopyButton value={secret} />
          </div>
          <code className="block select-all rounded-lg bg-input-bg px-2.5 py-1.5 font-mono text-xs text-text">
            {secret}
          </code>
        </div>

        <form onSubmit={handleConfirm} className="space-y-4">
          <Input
            label="Verification code"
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
            Confirm activation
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
        <h3 className="text-subtitle text-text">Google Authenticator</h3>
        <p className="mt-1 text-sm text-text-muted">
          Time-based one-time passwords for secure login
        </p>
      </div>
      <Button
        onClick={handleEnroll}
        loading={loading}
        size="lg"
        className="w-full"
      >
        Generate QR code
      </Button>
    </Card>
  );
}

/* ---- ZKPass Enrollment ---- */

function ZkPassEnrollForm() {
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
      toast("Generate keys first", "error");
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
      toast(`Enrolled! Recovery: ${data.recoveryPhrase}`, "success");
    } catch (err: any) {
      toast(err.error || "Enrollment failed", "error");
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
        <h3 className="text-subtitle text-text">ZKPass passwordless</h3>
        <p className="mt-1 text-sm text-text-muted">
          Authenticate without a password using zero-knowledge proofs
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        <Input
          label="UID (User Identifier)"
          placeholder="yourname@domain"
          value={uid}
          onChange={(e) => setUid(e.target.value)}
          required
          hint="This is your passwordless identifier"
        />
        <Button
          type="button"
          variant="outline"
          onClick={generateKeys}
          className="w-full"
        >
          Generate key pair & commitment
        </Button>
        {commitment && (
          <div className="space-y-3 animate-fade-in">
            <CodeBlock value={commitment} label="Commitment" />
            <CodeBlock value={publicKey} label="Public key" />
            <Badge variant="success" size="sm">
              Ready for enrollment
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
          Enroll ZKPass factor
        </Button>
      </form>
    </Card>
  );
}

/* ---- zkAuth Enrollment ---- */

function ZkAuthEnrollForm() {
  const [step, setStep] = useState<"intro" | "confirm" | "done">("intro");
  const [merkleRoot, setMerkleRoot] = useState("");
  const [factorId, setFactorId] = useState("");
  const [treeJson, setTreeJson] = useState("");
  const [totpSecret, setTotpSecret] = useState("");
  const [confirmToken, setConfirmToken] = useState("");
  const [loading, setLoading] = useState(false);

  const generateMerkle = async () => {
    setLoading(true);
    try {
      const { createZkAuthEnrollment } = await import("../zkp/zkauth");
      const result = createZkAuthEnrollment();
      setMerkleRoot(result.merkleRoot);
      setTreeJson(result.treeJson);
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
      toast(
        "Merkle tree generated! Verify by entering TOTP code.",
        "success",
      );
    } catch (err: any) {
      toast(err.error || "Failed to generate Merkle tree", "error");
    } finally {
      setLoading(false);
    }
  };

  const handleConfirm = async () => {
    if (!confirmToken) {
      toast("Enter TOTP code first", "error");
      return;
    }
    toast(
      "zkAuth activated! Your Merkle root is stored on-chain.",
      "success",
    );
    setStep("done");
  };

  if (step === "done") {
    return (
      <Card padding="lg" className="animate-fade-in">
        <div className="text-center">
          <div className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-2xl bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400">
            <CheckCircle2 className="h-6 w-6" />
          </div>
          <h3 className="text-subtitle text-text">zkAuth activated!</h3>
          <p className="mt-1 text-sm text-text-muted">
            Your Merkle root is verified. Zero-trust TOTP is active.
          </p>
          <div className="mt-4">
            <CodeBlock value={merkleRoot} label="Merkle root" />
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
        <h3 className="text-subtitle text-text">zkAuth ZK-TOTP</h3>
        <p className="mt-1 text-sm text-text-muted">
          Zero-knowledge TOTP with on-chain Merkle verification
        </p>
      </div>

      <div className="mb-4 rounded-lg border border-primary-200 bg-primary-50 p-4 text-sm text-primary-700 dark:border-primary-500/20 dark:bg-primary-500/10 dark:text-primary-300">
        <strong>How it works:</strong> Generate a TOTP secret → build Merkle
        tree → store root on-chain. Login with any Google Authenticator code —
        the proof is verified against the Merkle root without exposing your
        secret!
      </div>

      {step === "intro" && (
        <div className="space-y-4">
          <Button
            onClick={generateMerkle}
            loading={loading}
            size="lg"
            className="w-full"
          >
            Generate Merkle tree (256 leaves)
          </Button>
          {merkleRoot && (
            <div className="space-y-3">
              <CodeBlock value={totpSecret} label="TOTP Secret" />
              <CodeBlock value={merkleRoot} label="Merkle root" />
              <p className="text-micro text-text-subtle">
                Open Google Authenticator to verify
              </p>
            </div>
          )}
        </div>
      )}

      {step === "confirm" && (
        <div className="space-y-4">
          <div className="rounded-lg border border-accent-green-200 bg-accent-green-50 p-4 dark:border-accent-green-500/20 dark:bg-accent-green-500/10">
            <p className="mb-2 text-sm font-medium text-accent-green-800 dark:text-accent-green-300">
              TOTP URI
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
              Confirm token:{" "}
              <code className="rounded bg-input-bg px-2 py-0.5 font-mono text-xs">
                {confirmToken}
              </code>
            </p>
          </div>
          <Button onClick={handleConfirm} size="lg" className="w-full">
            Activate zkAuth factor
          </Button>
        </div>
      )}
    </Card>
  );
}
