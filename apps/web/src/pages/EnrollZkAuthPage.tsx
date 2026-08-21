import React, { useEffect, useRef, useState } from "react";
import { Activity } from "lucide-react";
import { useNavigate } from "react-router-dom";
import {
  FactorType,
  type EncryptedFactorEnvelope,
  type EnrollmentMetadataResponse,
  type ZkAuthEnrollRequest,
  type ZkAuthEnrollResponse,
  type ZkProofData,
} from "@blockchain-mfa/shared";
import { factorApi, zkauthApi } from "../api";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { CodeBlock } from "../components/ui/CodeBlock";
import { FlowProgress, type FlowStep } from "../components/ui/FlowProgress";
import { Input } from "../components/ui/Input";
import { TotpWindowMeter } from "../components/ui/TotpWindowMeter";
import { EnrollmentFactorGate } from "../components/security/EnrollmentFactorGate";
import { useEnrollmentFactor } from "../hooks/useEnrollmentFactor";
import { useI18n } from "../hooks/useI18n";
import { authorizeWallet, injectedMetaMask, registerZkAuthOnChain, type WalletOperation } from "../wallet/mfaFlow";
import type { Eip1193Provider } from "../wallet/metamask";
import {
  encryptedFactorEnvelope,
  encryptFactorPayload,
  getEncryptionPublicKey,
} from "../wallet/factorEnvelope";

interface WalletAuthorization {
  provider: Eip1193Provider;
  account: string;
  walletProofToken: string;
  operation?: WalletOperation;
}

interface ZkAuthArtifacts {
  treeJson: string;
  merkleRoot: string;
  baseStep: number;
  totpSecret: string;
  epoch: number;
  otpauthUri: string;
  qrCode: string;
}

interface ZkAuthConfirmation {
  factorId: string;
  nonce: string;
}

export interface EnrollZkAuthServices {
  listFactors: typeof factorApi.list;
  authorize(metadata: EnrollmentMetadataResponse): Promise<WalletAuthorization>;
  enrollmentMetadata(): Promise<EnrollmentMetadataResponse>;
  createArtifacts(): Promise<ZkAuthArtifacts>;
  encrypt(authorization: WalletAuthorization, artifacts: ZkAuthArtifacts): Promise<EncryptedFactorEnvelope>;
  registerOnChain(authorization: WalletAuthorization, metadata: EnrollmentMetadataResponse, merkleRoot: string): Promise<string | undefined>;
  enroll(data: ZkAuthEnrollRequest): Promise<ZkAuthEnrollResponse>;
  buildProof(artifacts: ZkAuthArtifacts, token: string, nonce: string): Promise<{ proof: ZkProofData; timestep: number } | null>;
  confirm(data: { factorId: string; timestep: number; proof: ZkProofData }): Promise<{ status: string; recoveryCodes?: string[] }>;
}

const defaultServices: EnrollZkAuthServices = {
  listFactors: factorApi.list,
  authorize: (metadata) => authorizeWallet(injectedMetaMask(), "enroll", metadata.chainId),
  enrollmentMetadata: factorApi.enrollmentMetadata,
  async createArtifacts() {
    const zkauth = await import("../zkp/zkauth");
    const artifacts = await zkauth.createZkAuthEnrollment();
    return { ...artifacts, qrCode: await zkauth.createQrDataUrl(artifacts.otpauthUri) };
  },
  async encrypt({ provider, account, operation }, artifacts) {
    const publicKey = await operation?.run(() => getEncryptionPublicKey(provider, account))
      ?? await getEncryptionPublicKey(provider, account);
    // No treeJson: the envelope shrinks from ~60 KB to ~200 bytes and readers
    // rebuild the tree from the secret deterministically.
    return encryptedFactorEnvelope(encryptFactorPayload(publicKey, {
      version: 2,
      factorType: "zk_totp",
      walletAddress: account,
      merkleRoot: artifacts.merkleRoot,
      baseStep: artifacts.baseStep,
      totpSecret: artifacts.totpSecret,
      epoch: artifacts.epoch,
    }));
  },
  registerOnChain({ provider, account, operation }, metadata, merkleRoot) {
    return registerZkAuthOnChain(provider, account, metadata, merkleRoot, operation);
  },
  enroll: zkauthApi.enroll,
  async buildProof(artifacts, token, nonce) {
    const zkauth = await import("../zkp/zkauth");
    const { currentServerTimestep } = await import("../lib/serverClock");
    return zkauth.generateZkAuthProofFromTree(artifacts.treeJson, token, {
      merkleRoot: artifacts.merkleRoot,
      nonce,
      // The API verifies against its own clock, so the candidate step must
      // come from server time — a skewed device clock broke confirmation here.
      timestep: currentServerTimestep(),
    });
  },
  confirm: zkauthApi.confirm,
};

export function EnrollZkAuthPage({ services = defaultServices }: { services?: EnrollZkAuthServices } = {}) {
  const navigate = useNavigate();
  const factorState = useEnrollmentFactor(FactorType.ZkTotp, services.listFactors);
  const [artifacts, setArtifacts] = useState<ZkAuthArtifacts | null>(null);
  const [authorization, setAuthorization] = useState<WalletAuthorization | null>(null);
  const [enrollmentMetadata, setEnrollmentMetadata] = useState<EnrollmentMetadataResponse | null>(null);
  const [confirmation, setConfirmation] = useState<ZkAuthConfirmation | null>(null);
  const [token, setToken] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [stage, setStage] = useState<string | null>(null);
  const { t } = useI18n();
  const operationRef = useRef<WalletOperation | undefined>(undefined);

  /** Getting the QR code: read settings, sign with the wallet, build the tree. */
  const prepareSteps: FlowStep[] = [
    { id: "metadata", label: t("flow.metadata") },
    { id: "wallet", label: t("flow.wallet"), hint: t("flow.wallet.hint") },
    { id: "tree", label: t("flow.tree"), hint: t("flow.tree.hint") },
  ];

  /**
   * Activating it. The chain step is the slow one — it waits for a receipt — and
   * it is skipped entirely once the factor is registered, so a retry after a bad
   * code goes straight to proving.
   */
  const confirmSteps: FlowStep[] = confirmation
    ? [
        { id: "proof", label: t("flow.proof"), hint: t("flow.proof.hint") },
        { id: "verify", label: t("flow.verify") },
      ]
    : [
        { id: "encrypt", label: t("flow.encrypt"), hint: t("flow.encrypt.hint") },
        { id: "chain", label: t("flow.chain"), hint: t("flow.chain.hint") },
        { id: "register", label: t("flow.register") },
        { id: "proof", label: t("flow.proof"), hint: t("flow.proof.hint") },
        { id: "verify", label: t("flow.verify") },
      ];

  const disposeOperation = () => {
    operationRef.current?.dispose();
    operationRef.current = undefined;
  };

  useEffect(() => () => disposeOperation(), []);

  const restartEnrollment = () => {
    disposeOperation();
    setArtifacts(null);
    setAuthorization(null);
    setEnrollmentMetadata(null);
    setConfirmation(null);
    setToken("");
    setError("");
    setStage(null);
    factorState.restart({ focus: true });
  };

  const prepare = async () => {
    setLoading(true);
    setError("");
    setStage("metadata");
    let nextAuthorization: WalletAuthorization | undefined;
    try {
      const metadata = await services.enrollmentMetadata();
      setStage("wallet");
      nextAuthorization = await services.authorize(metadata);
      operationRef.current = nextAuthorization.operation;
      setStage("tree");
      const nextArtifacts = await services.createArtifacts();
      setAuthorization(nextAuthorization);
      setEnrollmentMetadata(metadata);
      setArtifacts(nextArtifacts);
      setStage(null);
    } catch (cause) {
      if (nextAuthorization?.operation === operationRef.current) disposeOperation();
      setError((cause as { error?: string }).error || (cause instanceof Error ? cause.message : t("enroll.zkauth.setupFailed")));
    } finally {
      setLoading(false);
    }
  };

  const confirm = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!artifacts || !authorization || !enrollmentMetadata) return;
    setLoading(true);
    setError("");
    try {
      let currentConfirmation = confirmation;
      if (!currentConfirmation) {
        setStage("encrypt");
        const credentialEnvelope = await services.encrypt(authorization, artifacts);
        setStage("chain");
        const chainTxHash = await services.registerOnChain(authorization, enrollmentMetadata, artifacts.merkleRoot);
        setStage("register");
        const enrollment = await services.enroll({
          merkleRoot: artifacts.merkleRoot,
          baseStep: artifacts.baseStep,
          payloadVersion: 2,
          circuitVersion: "v1.0.0",
          walletProofToken: authorization.walletProofToken,
          credentialEnvelope,
          ...(chainTxHash ? { chainTxHash } : {}),
        });
        currentConfirmation = { factorId: enrollment.factorId, nonce: enrollment.confirmationNonce };
        setConfirmation(currentConfirmation);
      }
      setStage("proof");
      const generated = await services.buildProof(artifacts, token, currentConfirmation.nonce);
      if (!generated) throw new Error(t("enroll.zkauth.staleCode"));
      setStage("verify");
      const confirmed = await services.confirm({ factorId: currentConfirmation.factorId, timestep: generated.timestep, proof: generated.proof });
      setToken("");
      disposeOperation();
      // These are the only way back if the bound wallet is ever lost, and they
      // are shown exactly once — hold the screen until the user acknowledges.
      if (confirmed.recoveryCodes?.length) {
        setRecoveryCodes(confirmed.recoveryCodes);
        return;
      }
      await factorState.reload({ focus: true });
    } catch (cause) {
      setError((cause as { error?: string }).error || (cause instanceof Error ? cause.message : t("enroll.zkauth.failed")));
    } finally { setLoading(false); }
  };

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8"><h1 className="text-title text-text">{t("enroll.zkauth.pageTitle")}</h1><p className="mt-1 text-sm text-text-muted">{t("enroll.zkauth.lead")}</p></div>
      <EnrollmentFactorGate
        protocol="zkAuth"
        view={factorState.view}
        focusRequest={factorState.focusRequest}
        onReload={() => void factorState.reload({ focus: true })}
        onRestart={restartEnrollment}
        onManage={() => navigate("/security")}
      >
          <Card variant="elevated" padding="lg">
          {recoveryCodes ? (
            <div className="space-y-5">
              <h2 className="text-lg font-semibold text-text">{t("enroll.recovery.title")}</h2>
              <p className="text-sm text-text-muted">{t("enroll.recovery.explain")}</p>
              <ul className="grid grid-cols-2 gap-2" aria-label={t("enroll.recovery.listLabel")}>
                {recoveryCodes.map((code) => (
                  // bg-surface-muted is not a theme token, so these sat on no
                  // background at all — the one screen the user must be able to
                  // read carefully rendered as bare text.
                  <li key={code} className="rounded-lg border border-border-default bg-surface-card-hover px-3 py-2 text-center font-mono text-sm text-text">
                    {code}
                  </li>
                ))}
              </ul>
              <Button
                className="w-full"
                size="lg"
                onClick={async () => {
                  setRecoveryCodes(null);
                  await factorState.reload({ focus: true });
                }}
              >
                {t("enroll.recovery.ack")}
              </Button>
            </div>
          ) : !artifacts ? (
            <div className="space-y-5 text-center">
              <Activity className="mx-auto h-10 w-10 text-primary-500" />
              <p className="text-sm text-text-muted">{t("enroll.zkauth.prepareLead")}</p>
              <Button className="w-full" size="lg" loading={loading} onClick={prepare}>{t("enroll.zkauth.prepare")}</Button>
              <FlowProgress steps={prepareSteps} activeId={stage} failed={Boolean(error)} className="text-left" />
              {error && <p role="alert" className="text-sm text-danger-600">{error}</p>}
            </div>
          ) : (
            <form className="space-y-5" onSubmit={confirm}>
              <p className="text-sm text-text-muted">{t("enroll.zkauth.scanLead")}</p>
              <div className="flex justify-center"><img src={artifacts.qrCode} alt={t("enroll.zkauth.qrAlt")} className="h-48 w-48 rounded-xl bg-white p-3" /></div>
              <CodeBlock value={artifacts.otpauthUri} label={t("enroll.zkauth.uriLabel")} />
              <div className="space-y-2.5">
                <Input label={t("login.factorName.totp")} inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={token} onChange={(event) => setToken(event.target.value.replace(/\D/g, "").slice(0, 6))} required />
                <TotpWindowMeter active={!loading} />
              </div>
              <FlowProgress steps={confirmSteps} activeId={stage} failed={Boolean(error)} />
              {error && <p role="alert" className="text-sm text-danger-600">{error}</p>}
              <Button type="submit" className="w-full" size="lg" loading={loading} disabled={token.length !== 6}>{t("enroll.zkauth.confirm")}</Button>
            </form>
          )}
        </Card>
      </EnrollmentFactorGate>
    </div>
  );
}
