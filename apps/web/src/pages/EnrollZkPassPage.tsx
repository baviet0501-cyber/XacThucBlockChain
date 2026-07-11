import React, { useState } from "react";
import { Fingerprint } from "lucide-react";
import type {
  EnrollmentMetadataResponse,
  ZkPassEnrollmentChallengeResponse,
  ZkPassEnrollRequest,
  ZkProofData,
} from "@blockchain-mfa/shared";
import { factorApi, zkpassApi } from "../api";
import { sha256Hex } from "../crypto";
import { deriveZkPassSecret } from "../crypto/zkpassSecret";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { Input } from "../components/ui/Input";
import { injectedMetaMask } from "../wallet/mfaFlow";
import { authorizeWallet, registerZkPassOnChain, type WalletOperation } from "../wallet/mfaFlow";
import type { Eip1193Provider } from "../wallet/metamask";

interface WalletAuthorization {
  provider: Eip1193Provider;
  account: string;
  walletProofToken: string;
  operation?: WalletOperation;
}

export interface EnrollZkPassServices {
  authorize(metadata: EnrollmentMetadataResponse): Promise<WalletAuthorization>;
  enrollmentMetadata(): Promise<EnrollmentMetadataResponse>;
  enrollmentChallenge(data: { uid: string }): Promise<ZkPassEnrollmentChallengeResponse>;
  buildProof(uid: string, passphrase: string, nonce: string): Promise<{ commitment: string; proof: ZkProofData }>;
  registerOnChain(authorization: WalletAuthorization, metadata: EnrollmentMetadataResponse, commitment: string, uidHash: string): Promise<string | undefined>;
  enroll(data: ZkPassEnrollRequest): Promise<{ factorId: string; status: string }>;
}

const defaultServices: EnrollZkPassServices = {
  authorize: (metadata) => authorizeWallet(injectedMetaMask(), "enroll", metadata.chainId),
  enrollmentMetadata: factorApi.enrollmentMetadata,
  enrollmentChallenge: zkpassApi.createEnrollmentChallenge,
  async buildProof(uid, passphrase, nonce) {
    const secret = await deriveZkPassSecret(uid, passphrase);
    const zkp = await import("../zkp");
    const proof = await zkp.generateRealZKPassProof(uid, nonce, secret);
    const commitment = proof.pub_signals[0];
    if (!commitment) throw new Error("ZKPass proof did not produce a commitment");
    return { commitment, proof };
  },
  registerOnChain({ provider, account, operation }, metadata, commitment, uidHash) {
    return registerZkPassOnChain(provider, account, metadata, commitment, uidHash, operation);
  },
  enroll: zkpassApi.enroll,
};

export function EnrollZkPassPage({ services = defaultServices }: { services?: EnrollZkPassServices } = {}) {
  const [uid, setUid] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [completed, setCompleted] = useState(false);

  const enroll = async (event: React.FormEvent) => {
    event.preventDefault();
    if (passphrase !== confirmation) {
      setError("The ZKPass passphrases do not match.");
      return;
    }
    setLoading(true);
    setError("");
    let authorization: WalletAuthorization | undefined;
    try {
      const metadata = await services.enrollmentMetadata();
      authorization = await services.authorize(metadata);
      const enrollmentChallenge = await services.enrollmentChallenge({ uid });
      const { commitment, proof } = await services.buildProof(uid, passphrase, enrollmentChallenge.nonce);
      const chainTxHash = await services.registerOnChain(
        authorization,
        metadata,
        commitment,
        `0x${await sha256Hex(uid.trim().toLowerCase())}`
      );
      await services.enroll({
        uid,
        commitment,
        circuitVersion: "v1.0.0",
        walletProofToken: authorization.walletProofToken,
        enrollmentId: enrollmentChallenge.enrollmentId,
        proof,
        ...(chainTxHash ? { chainTxHash } : {}),
      });
      setPassphrase("");
      setConfirmation("");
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
      <div className="mb-8"><h1 className="text-title text-text">Enroll ZKPass</h1><p className="mt-1 text-sm text-text-muted">Create a passphrase-derived ZK proof and register this factor independently.</p></div>
      <Card padding="lg">
        {completed ? (
          <div className="space-y-4 text-center"><Fingerprint className="mx-auto h-10 w-10 text-accent-green-500" /><h2 className="text-subtitle text-text">ZKPass is active</h2><p className="text-sm text-text-muted">Keep your passphrase private. It is needed locally to create future proofs.</p></div>
        ) : (
          <form className="space-y-4" onSubmit={enroll}>
            <Input label="UID" value={uid} onChange={(event) => setUid(event.target.value)} required hint="Usually your account email." />
            <Input label="ZKPass passphrase" type="password" value={passphrase} onChange={(event) => setPassphrase(event.target.value)} required hint="This is derived only in this browser and is never sent to the API." />
            <Input label="Confirm ZKPass passphrase" type="password" value={confirmation} onChange={(event) => setConfirmation(event.target.value)} required />
            {error && <p role="alert" className="text-sm text-danger-600">{error}</p>}
            <Button type="submit" className="w-full" size="lg" loading={loading}>Enroll ZKPass</Button>
          </form>
        )}
      </Card>
    </div>
  );
}
