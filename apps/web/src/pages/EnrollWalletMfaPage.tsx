import { useEffect, useRef, useState } from "react";
import { ShieldCheck, WalletCards } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { walletMfaApi } from "../api";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { CodeBlock } from "../components/ui/CodeBlock";
import { Input } from "../components/ui/Input";
import { toast } from "../components/ui/Toast";
import { useI18n } from "../hooks/useI18n";
import { encryptCredentialBundle, getEncryptionPublicKey, type CredentialBundleV1 } from "../wallet/credentialBundle";
import {
  authorizeWallet,
  injectedMetaMask,
  registerWalletFactors,
  WalletFactorRegistrationError,
  type WalletFactorTxHashes,
  type WalletOperation,
} from "../wallet/mfaFlow";
import type { Eip1193Provider } from "../wallet/metamask";
import { generateZkSecret } from "../wallet/zkSecret";
import type { WalletMfaPrepareResponse, ZkProofData } from "@blockchain-mfa/shared";
import {
  clearPendingWalletEnrollment,
  clearWalletSetupContext,
  setPendingWalletEnrollment,
} from "../wallet/setupContext";

export interface PendingEnrollment {
  provider: Eip1193Provider;
  operation: WalletOperation;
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

export interface EnrollWalletMfaServices {
  getProvider(): Eip1193Provider;
  authorize(
    provider: Eip1193Provider,
    setupToken: string | undefined,
    onAbort: (error: Error) => void,
    onOperation: (operation: WalletOperation) => void
  ): ReturnType<typeof authorizeWallet>;
  createArtifacts(operation: WalletOperation): Promise<{ treeJson: string; merkleRoot: string; baseStep: number; otpauthUri: string; qrCode: string }>;
  buildPreparation(pending: PendingEnrollment, totp: string, operation: WalletOperation): Promise<{
    commitment: string;
    ciphertext: string;
    zkauthTimestep: number;
    zkpassProof: ZkProofData;
    zkauthProof: ZkProofData;
  }>;
  register: typeof registerWalletFactors;
}

interface PendingChainEnrollment {
  provider: Eip1193Provider;
  operation: WalletOperation;
  account: string;
  prepared: WalletMfaPrepareResponse;
  txHashes: WalletFactorTxHashes;
}

const defaultServices: EnrollWalletMfaServices = {
  getProvider: injectedMetaMask,
  authorize: (provider, setupToken, onAbort, onOperation) => authorizeWallet(provider, "bind", {
    recoveryToken: setupToken,
    onAbort,
    onOperation,
  }),
  async createArtifacts(operation) {
    const zkauthModule = await import("../zkp/zkauth");
    await operation.checkpoint();
    const zkAuth = await zkauthModule.createZkAuthEnrollment();
    await operation.checkpoint();
    const qrCode = await zkauthModule.createQrDataUrl(zkAuth.otpauthUri);
    await operation.checkpoint();
    return { ...zkAuth, qrCode };
  },
  async buildPreparation(pending, totp, operation) {
    const [zkpModule, zkauthModule] = await Promise.all([import("../zkp"), import("../zkp/zkauth")]);
    await operation.checkpoint();
    const zkpassProof = await zkpModule.generateRealZKPassProof(pending.uid, pending.zkpassNonce, pending.zkSecret);
    await operation.checkpoint();
    const commitment = zkpassProof.pub_signals[0];
    if (!commitment) throw new Error("ZKPass commitment is missing");
    const zkauth = await zkauthModule.generateZkAuthProofFromTree(pending.treeJson, totp, {
      merkleRoot: pending.merkleRoot,
      nonce: pending.zkauthNonce,
      timestep: Math.floor(Date.now() / 30_000),
    });
    await operation.checkpoint();
    if (!zkauth) throw new Error("The authenticator code is invalid for this enrollment");
    const bundle: CredentialBundleV1 = {
      version: 1,
      walletAddress: pending.account,
      zkPassSecret: pending.zkSecret,
      zkAuth: { treeJson: pending.treeJson, root: pending.merkleRoot, baseStep: pending.baseStep },
    };
    const publicKey = await getEncryptionPublicKey(pending.provider, pending.account);
    await operation.checkpoint();
    return {
      commitment,
      zkpassProof,
      zkauthProof: zkauth.proof,
      zkauthTimestep: zkauth.timestep,
      ciphertext: encryptCredentialBundle(publicKey, bundle),
    };
  },
  register: registerWalletFactors,
};

export function EnrollWalletMfaPage({
  services = defaultServices,
  setupToken,
}: { services?: EnrollWalletMfaServices; setupToken?: string } = {}) {
  const { t } = useI18n();
  const navigate = useNavigate();
  const [pending, setPending] = useState<PendingEnrollment | null>(null);
  const [totp, setTotp] = useState("");
  const [loading, setLoading] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [completed, setCompleted] = useState(false);
  const [chainPending, setChainPending] = useState<PendingChainEnrollment | null>(null);
  const [error, setError] = useState("");
  const operationRef = useRef<WalletOperation | null>(null);
  const mountedRef = useRef(false);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      operationRef.current?.dispose();
      operationRef.current = null;
    };
  }, []);

  const begin = async () => {
    setLoading(true);
    setError("");
    clearPendingWalletEnrollment();
    let operation: WalletOperation | undefined;
    let retained = false;
    try {
      const provider = services.getProvider();
      const authorized = await services.authorize(provider, setupToken, (abortError) => {
          setPending(null);
          setTotp("");
          setError(abortError.message);
      }, (createdOperation) => {
        if (!mountedRef.current) createdOperation.dispose();
        else operationRef.current = createdOperation;
      });
      operation = authorized.operation;
      const enrollment = await operation.run(() => walletMfaApi.enrollChallenge({
        walletProofToken: authorized.walletProofToken,
        recoveryToken: setupToken,
      }));
      const zkAuth = await operation.run(() => services.createArtifacts(operation!));
      await operation.checkpoint();
      setPending({
        provider,
        operation,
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
        qrCode: zkAuth.qrCode,
      });
      retained = true;
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : t("walletMfa.failed"));
    } finally {
      if (!retained) {
        operation?.dispose();
        if (operationRef.current === operation) operationRef.current = null;
      }
      setLoading(false);
    }
  };

  const finishChainEnrollment = async (state: PendingChainEnrollment) => {
    setLoading(true);
    setError("");
    let txHashes = { ...state.txHashes };
    try {
      const transactions = await services.register(
        state.provider,
        state.account,
        state.prepared,
        {
          operation: state.operation,
          txHashes,
          onProgress: (next) => {
            txHashes = { ...next };
            setPendingWalletEnrollment({ enrollmentId: state.prepared.enrollmentId, ...txHashes });
            setChainPending((current) => current ? { ...current, txHashes } : current);
          },
        }
      );
      txHashes = transactions;
      setChainPending((current) => current ? { ...current, txHashes } : current);
    } catch (cause) {
      if (cause instanceof WalletFactorRegistrationError) txHashes = cause.txHashes;
      setPendingWalletEnrollment({ enrollmentId: state.prepared.enrollmentId, ...txHashes });
      setChainPending((current) => current ? { ...current, txHashes } : current);
    }

    try {
      const result = await state.operation.run(() => walletMfaApi.complete({
        enrollmentId: state.prepared.enrollmentId,
        ...txHashes,
        recoveryToken: setupToken,
      }));
      await state.operation.checkpoint();
      setRecoveryCodes(result.recoveryCodes);
      setCompleted(true);
      clearPendingWalletEnrollment();
      setChainPending(null);
      setPending(null);
      setTotp("");
      if (setupToken) clearWalletSetupContext();
      toast(t("walletMfa.complete"), "success");
      state.operation.dispose();
      if (operationRef.current === state.operation) operationRef.current = null;
    } catch (cause) {
      const message = (cause as { error?: string })?.error || (cause instanceof Error ? cause.message : t("walletMfa.failed"));
      setError(message);
      setChainPending({ ...state, txHashes });
    } finally {
      setLoading(false);
    }
  };

  const finish = async () => {
    if (!pending || !/^\d{6}$/.test(totp)) return;
    setLoading(true);
    setError("");
    const operation = pending.operation;
    try {
      const preparation = await operation.run(() => services.buildPreparation(pending, totp, operation));
      const prepared = await operation.run(() => walletMfaApi.prepare({
        enrollmentId: pending.enrollmentId,
        walletProofToken: pending.walletProofToken,
        ciphertext: preparation.ciphertext,
        commitment: preparation.commitment,
        merkleRoot: pending.merkleRoot,
        baseStep: pending.baseStep,
        zkauthTimestep: preparation.zkauthTimestep,
        zkpassProof: preparation.zkpassProof,
        zkauthProof: preparation.zkauthProof,
        zkpassCircuitVersion: "v1.0.0",
        zkauthCircuitVersion: "v1.0.0",
        recoveryToken: setupToken,
      }));
      const chainState: PendingChainEnrollment = {
        provider: pending.provider,
        operation,
        account: pending.account,
        prepared,
        txHashes: {},
      };
      setPendingWalletEnrollment({ enrollmentId: prepared.enrollmentId });
      setPending(null);
      setTotp("");
      setChainPending(chainState);
      setLoading(false);
      await finishChainEnrollment(chainState);
    } catch (cause) {
      setError((cause as { error?: string })?.error || (cause instanceof Error ? cause.message : t("walletMfa.failed")));
      setLoading(false);
    }
  };

  const continueAfterSuccess = () => {
    setRecoveryCodes([]);
    navigate(setupToken ? "/login" : "/", { replace: true });
  };

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8">
        <h1 className="text-title text-text">{t("walletMfa.title")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("walletMfa.subtitle")}</p>
      </div>
      <Card padding="lg">
        {error && <p role="alert" className="mb-4 text-sm text-danger-600">{error}</p>}
        {completed ? (
          <div className="space-y-4 text-center">
            <ShieldCheck className="mx-auto h-10 w-10 text-accent-green-500" />
            <h2 className="text-subtitle text-text">{t("walletMfa.complete")}</h2>
            {recoveryCodes.length > 0 && (
              <CodeBlock value={recoveryCodes.join("\n")} label={t("walletMfa.recoveryCodes")} />
            )}
            <Button className="w-full" size="lg" onClick={continueAfterSuccess}>
              {t(setupToken ? "walletMfa.continueLogin" : "walletMfa.continueApp")}
            </Button>
          </div>
        ) : chainPending ? (
          <div className="space-y-4 text-center">
            <WalletCards className="mx-auto h-10 w-10 text-primary-500" />
            <p className="text-sm text-text-muted">{t("walletMfa.pendingTransactions")}</p>
            <Button className="w-full" size="lg" loading={loading} onClick={() => finishChainEnrollment(chainPending)}>
              {t("walletMfa.retryTransactions")}
            </Button>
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
