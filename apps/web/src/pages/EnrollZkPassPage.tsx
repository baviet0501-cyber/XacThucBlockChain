import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  FactorType,
  type EncryptedFactorEnvelope,
  type EnrollmentMetadataResponse,
  type ZkPassEnrollmentChallengeResponse,
  type ZkPassEnrollRequest,
  type ZkProofData,
} from "@blockchain-mfa/shared";
import { factorApi, zkpassApi } from "../api";
import { sha256Hex } from "../crypto";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { FlowProgress, type FlowStep } from "../components/ui/FlowProgress";
import { EnrollmentFactorGate } from "../components/security/EnrollmentFactorGate";
import { useEnrollmentFactor } from "../hooks/useEnrollmentFactor";
import { useI18n } from "../hooks/useI18n";
import { injectedMetaMask } from "../wallet/mfaFlow";
import { authorizeWallet, registerZkPassOnChain, type WalletOperation } from "../wallet/mfaFlow";
import type { Eip1193Provider } from "../wallet/metamask";
import { generateZkSecret } from "../wallet/zkSecret";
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

export interface EnrollZkPassServices {
  listFactors: typeof factorApi.list;
  authorize(metadata: EnrollmentMetadataResponse): Promise<WalletAuthorization>;
  enrollmentMetadata(): Promise<EnrollmentMetadataResponse>;
  enrollmentChallenge(): Promise<ZkPassEnrollmentChallengeResponse>;
  generateSecret(): string;
  buildProof(uid: string, secret: string, nonce: string): Promise<{ commitment: string; proof: ZkProofData }>;
  encrypt(authorization: WalletAuthorization, uid: string, secret: string, commitment: string): Promise<EncryptedFactorEnvelope>;
  registerOnChain(authorization: WalletAuthorization, metadata: EnrollmentMetadataResponse, commitment: string, uidHash: string): Promise<string | undefined>;
  enroll(data: ZkPassEnrollRequest): Promise<{ factorId: string; status: string }>;
}

const defaultServices: EnrollZkPassServices = {
  listFactors: factorApi.list,
  authorize: (metadata) => authorizeWallet(injectedMetaMask(), "enroll", metadata.chainId),
  enrollmentMetadata: factorApi.enrollmentMetadata,
  enrollmentChallenge: () => zkpassApi.createEnrollmentChallenge({}),
  generateSecret: generateZkSecret,
  async buildProof(uid, secret, nonce) {
    const zkp = await import("../zkp");
    const proof = await zkp.generateRealZKPassProof(uid, nonce, secret);
    const commitment = proof.pub_signals[0];
    if (!commitment) throw new Error("ZKPass proof did not produce a commitment");
    return { commitment, proof };
  },
  async encrypt({ provider, account, operation }, uid, secret, commitment) {
    const publicKey = await operation?.run(() => getEncryptionPublicKey(provider, account))
      ?? await getEncryptionPublicKey(provider, account);
    return encryptedFactorEnvelope(encryptFactorPayload(publicKey, {
      version: 1,
      factorType: "zk_passwordless",
      walletAddress: account,
      uid,
      secret,
      commitment,
    }));
  },
  registerOnChain({ provider, account, operation }, metadata, commitment, uidHash) {
    return registerZkPassOnChain(provider, account, metadata, commitment, uidHash, operation);
  },
  enroll: zkpassApi.enroll,
};

export function EnrollZkPassPage({ services = defaultServices }: { services?: EnrollZkPassServices } = {}) {
  const navigate = useNavigate();
  const factorState = useEnrollmentFactor(FactorType.ZkPasswordless, services.listFactors);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [stage, setStage] = useState<string | null>(null);
  const { t } = useI18n();

  const restartEnrollment = () => {
    setError("");
    setStage(null);
    factorState.restart({ focus: true });
  };

  /** Every step is a separate wallet or browser wait, so each one is named. */
  const steps: FlowStep[] = [
    { id: "metadata", label: t("flow.metadata") },
    { id: "wallet", label: t("flow.wallet"), hint: t("flow.wallet.hint") },
    { id: "secret", label: t("flow.secret") },
    { id: "proof", label: t("flow.proof"), hint: t("flow.proof.hint") },
    { id: "encrypt", label: t("flow.encrypt"), hint: t("flow.encrypt.hint") },
    { id: "chain", label: t("flow.chain"), hint: t("flow.chain.hint") },
    { id: "register", label: t("flow.register") },
  ];

  const enroll = async () => {
    setLoading(true);
    setError("");
    setStage("metadata");
    let authorization: WalletAuthorization | undefined;
    try {
      const metadata = await services.enrollmentMetadata();
      setStage("wallet");
      authorization = await services.authorize(metadata);
      setStage("secret");
      const enrollmentChallenge = await services.enrollmentChallenge();
      const secret = services.generateSecret();
      setStage("proof");
      const { commitment, proof } = await services.buildProof(enrollmentChallenge.uid, secret, enrollmentChallenge.nonce);
      setStage("encrypt");
      const credentialEnvelope = await services.encrypt(authorization, enrollmentChallenge.uid, secret, commitment);
      setStage("chain");
      const chainTxHash = await services.registerOnChain(
        authorization,
        metadata,
        commitment,
        `0x${await sha256Hex(enrollmentChallenge.uid)}`
      );
      setStage("register");
      await services.enroll({
        uid: enrollmentChallenge.uid,
        commitment,
        circuitVersion: "v1.0.0",
        walletProofToken: authorization.walletProofToken,
        enrollmentId: enrollmentChallenge.enrollmentId,
        proof,
        credentialEnvelope,
        ...(chainTxHash ? { chainTxHash } : {}),
      });
      await factorState.reload({ focus: true });
    } catch (cause) {
      setError((cause as { error?: string }).error || (cause instanceof Error ? cause.message : t("enroll.zkpass.failed")));
    } finally {
      authorization?.operation?.dispose();
      setLoading(false);
    }
  };

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8"><h1 className="text-title text-text">{t("enroll.zkpass.pageTitle")}</h1><p className="mt-1 text-sm text-text-muted">{t("enroll.zkpass.lead")}</p></div>
      <EnrollmentFactorGate
        protocol="ZKPass"
        view={factorState.view}
        focusRequest={factorState.focusRequest}
        onReload={() => void factorState.reload({ focus: true })}
        onRestart={restartEnrollment}
        onManage={() => navigate("/security")}
      >
        <Card variant="elevated" padding="lg">
          <div className="space-y-4">
            <p className="text-sm text-text-muted">{t("enroll.zkpass.explain")}</p>
            <FlowProgress steps={steps} activeId={stage} failed={Boolean(error)} />
            {error && <p role="alert" className="text-sm text-danger-600">{error}</p>}
            <Button type="button" className="w-full" size="lg" loading={loading} onClick={enroll}>{t("enroll.zkpass.action")}</Button>
          </div>
        </Card>
      </EnrollmentFactorGate>
    </div>
  );
}
