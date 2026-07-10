import { useEffect, useState } from "react";
import { ShieldCheck, WalletCards } from "lucide-react";
import { walletMfaApi } from "../api";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { CodeBlock } from "../components/ui/CodeBlock";
import { Input } from "../components/ui/Input";
import { toast } from "../components/ui/Toast";
import { useI18n } from "../hooks/useI18n";
import { encryptCredentialBundle, getEncryptionPublicKey, type CredentialBundleV1 } from "../wallet/credentialBundle";
import { authorizeWallet, injectedMetaMask, registerWalletFactors } from "../wallet/mfaFlow";
import { observeMetaMask, type Eip1193Provider } from "../wallet/metamask";
import { generateZkSecret } from "../wallet/zkSecret";

interface PendingEnrollment {
  provider: Eip1193Provider;
  account: string;
  walletProofToken: string;
  enrollmentId: string;
  uid: string;
  zkpassNonce: string;
  zkauthNonce: string;
  zkSecret: string;
  treeJson: string;
  merkleRoot: string;
  baseStep: number;
  otpauthUri: string;
  qrCode: string;
}

export function EnrollWalletMfaPage() {
  const { t } = useI18n();
  const [pending, setPending] = useState<PendingEnrollment | null>(null);
  const [totp, setTotp] = useState("");
  const [loading, setLoading] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!pending) return;
    return observeMetaMask(
      pending.provider,
      (change) => {
        const invalid = change.type === "chainChanged"
          ? !change.supported
          : change.accounts[0]?.toLowerCase() !== pending.account;
        if (invalid) {
          setPending(null);
          setTotp("");
          setError(t("walletMfa.sessionChanged"));
        }
      },
      (eventError) => setError(eventError.message)
    );
  }, [pending, t]);

  const begin = async () => {
    setLoading(true);
    setError("");
    try {
      const provider = injectedMetaMask();
      const authorized = await authorizeWallet(provider, "bind");
      const enrollment = await walletMfaApi.enrollChallenge({
        walletProofToken: authorized.walletProofToken,
      });
      const [{ createZkAuthEnrollment, createQrDataUrl }] = await Promise.all([
        import("../zkp/zkauth"),
      ]);
      const zkAuth = await createZkAuthEnrollment();
      const qrCode = await createQrDataUrl(zkAuth.otpauthUri);
      setPending({
        provider,
        account: authorized.account,
        walletProofToken: authorized.walletProofToken,
        enrollmentId: enrollment.enrollmentId,
        uid: enrollment.uid,
        zkpassNonce: enrollment.zkpassNonce,
        zkauthNonce: enrollment.zkauthNonce,
        zkSecret: generateZkSecret(),
        treeJson: zkAuth.treeJson,
        merkleRoot: zkAuth.merkleRoot,
        baseStep: zkAuth.baseStep,
        otpauthUri: zkAuth.otpauthUri,
        qrCode,
      });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : t("walletMfa.failed"));
    } finally {
      setLoading(false);
    }
  };

  const finish = async () => {
    if (!pending || !/^\d{6}$/.test(totp)) return;
    setLoading(true);
    setError("");
    try {
      const [{ generateRealZKPassProof }, { generateZkAuthProofFromTree }] = await Promise.all([
        import("../zkp"),
        import("../zkp/zkauth"),
      ]);
      const zkpassProof = await generateRealZKPassProof(
        pending.uid,
        pending.zkpassNonce,
        pending.zkSecret
      );
      const commitment = zkpassProof.pub_signals[0];
      if (!commitment) throw new Error("ZKPass commitment is missing");
      const zkauth = await generateZkAuthProofFromTree(pending.treeJson, totp, {
        merkleRoot: pending.merkleRoot,
        nonce: pending.zkauthNonce,
        timestep: pending.baseStep,
      });
      if (!zkauth) throw new Error(t("walletMfa.invalidTotp"));
      const bundle: CredentialBundleV1 = {
        version: 1,
        walletAddress: pending.account,
        zkPassSecret: pending.zkSecret,
        zkAuth: {
          treeJson: pending.treeJson,
          root: pending.merkleRoot,
          baseStep: pending.baseStep,
        },
      };
      const publicKey = await getEncryptionPublicKey(pending.provider, pending.account);
      const ciphertext = encryptCredentialBundle(publicKey, bundle);
      const prepared = await walletMfaApi.prepare({
        enrollmentId: pending.enrollmentId,
        walletProofToken: pending.walletProofToken,
        ciphertext,
        commitment,
        merkleRoot: pending.merkleRoot,
        baseStep: pending.baseStep,
        zkpassProof,
        zkauthProof: zkauth.proof,
        zkpassCircuitVersion: "v1.0.0",
        zkauthCircuitVersion: "v1.0.0",
      });
      const transactions = await registerWalletFactors(
        pending.provider,
        pending.account,
        prepared
      );
      const completed = await walletMfaApi.complete({
        enrollmentId: prepared.enrollmentId,
        ...transactions,
      });
      setRecoveryCodes(completed.recoveryCodes);
      setPending(null);
      setTotp("");
      toast(t("walletMfa.complete"), "success");
    } catch (cause) {
      setError((cause as { error?: string })?.error || (cause instanceof Error ? cause.message : t("walletMfa.failed")));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8">
        <h1 className="text-title text-text">{t("walletMfa.title")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("walletMfa.subtitle")}</p>
      </div>
      <Card padding="lg">
        {error && <p role="alert" className="mb-4 text-sm text-danger-600">{error}</p>}
        {recoveryCodes.length > 0 ? (
          <div className="space-y-4 text-center">
            <ShieldCheck className="mx-auto h-10 w-10 text-accent-green-500" />
            <h2 className="text-subtitle text-text">{t("walletMfa.complete")}</h2>
            <CodeBlock value={recoveryCodes.join("\n")} label={t("walletMfa.recoveryCodes")} />
          </div>
        ) : !pending ? (
          <div className="space-y-5 text-center">
            <WalletCards className="mx-auto h-10 w-10 text-primary-500" />
            <p className="text-sm text-text-muted">{t("walletMfa.connectHint")}</p>
            <Button onClick={begin} loading={loading} size="lg" className="w-full">
              {t("walletMfa.connect")}
            </Button>
          </div>
        ) : (
          <div className="space-y-5">
            <p className="text-sm text-text-muted">{t("walletMfa.scan")}</p>
            <div className="flex justify-center">
              <img src={pending.qrCode} alt="Wallet MFA Google Authenticator QR" className="h-48 w-48 rounded-xl bg-white p-3" />
            </div>
            <CodeBlock value={pending.otpauthUri} label={t("walletMfa.authUri")} />
            <Input
              label={t("walletMfa.totp")}
              value={totp}
              onChange={(event) => setTotp(event.target.value.replace(/\D/g, "").slice(0, 6))}
              inputMode="numeric"
              maxLength={6}
            />
            <Button onClick={finish} disabled={totp.length !== 6} loading={loading} size="lg" className="w-full">
              {t("walletMfa.finish")}
            </Button>
          </div>
        )}
      </Card>
    </div>
  );
}
