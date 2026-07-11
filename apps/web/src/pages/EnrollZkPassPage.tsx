import React, { useState } from "react";
import { Fingerprint } from "lucide-react";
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
import { EnrollmentFactorGate } from "../components/security/EnrollmentFactorGate";
import { useEnrollmentFactor } from "../hooks/useEnrollmentFactor";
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
  const [completed, setCompleted] = useState(false);

  const restartEnrollment = () => {
    setError("");
    setCompleted(false);
    factorState.restart();
  };

  const enroll = async () => {
    setLoading(true);
    setError("");
    let authorization: WalletAuthorization | undefined;
    try {
      const metadata = await services.enrollmentMetadata();
      authorization = await services.authorize(metadata);
      const enrollmentChallenge = await services.enrollmentChallenge();
      const secret = services.generateSecret();
      const { commitment, proof } = await services.buildProof(enrollmentChallenge.uid, secret, enrollmentChallenge.nonce);
      const credentialEnvelope = await services.encrypt(authorization, enrollmentChallenge.uid, secret, commitment);
      const chainTxHash = await services.registerOnChain(
        authorization,
        metadata,
        commitment,
        `0x${await sha256Hex(enrollmentChallenge.uid)}`
      );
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
      setCompleted(true);
    } catch (cause) {
      setError((cause as { error?: string }).error || (cause instanceof Error ? cause.message : "ZKPass enrollment failed"));
    } finally {
      authorization?.operation?.dispose();
      setLoading(false);
    }
  };

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8"><h1 className="text-title text-text">Enroll ZKPass</h1><p className="mt-1 text-sm text-text-muted">Generate a random wallet-encrypted secret and register this factor independently.</p></div>
      <EnrollmentFactorGate
        protocol="ZKPass"
        view={factorState.view}
        onReload={() => void factorState.reload()}
        onRestart={restartEnrollment}
        onManage={() => navigate("/security")}
      >
        <Card padding="lg">
          {completed ? (
            <div className="space-y-4 text-center"><Fingerprint className="mx-auto h-10 w-10 text-accent-green-500" /><h2 className="text-subtitle text-text">ZKPass is active</h2><p className="text-sm text-text-muted">The generated secret is encrypted for your MetaMask account and stored only as ciphertext.</p></div>
          ) : (
            <div className="space-y-4">
              <p className="text-sm text-text-muted">A random UID and ZK secret will be generated locally. MetaMask encrypts the secret before the API stores it.</p>
              {error && <p role="alert" className="text-sm text-danger-600">{error}</p>}
              <Button type="button" className="w-full" size="lg" loading={loading} onClick={enroll}>Enroll ZKPass</Button>
            </div>
          )}
        </Card>
      </EnrollmentFactorGate>
    </div>
  );
}
