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
import { Input } from "../components/ui/Input";
import { EnrollmentFactorGate } from "../components/security/EnrollmentFactorGate";
import { useEnrollmentFactor } from "../hooks/useEnrollmentFactor";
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
  const operationRef = useRef<WalletOperation | undefined>(undefined);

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
    factorState.restart({ focus: true });
  };

  const prepare = async () => {
    setLoading(true);
    setError("");
    let nextAuthorization: WalletAuthorization | undefined;
    try {
      const metadata = await services.enrollmentMetadata();
      nextAuthorization = await services.authorize(metadata);
      operationRef.current = nextAuthorization.operation;
      const nextArtifacts = await services.createArtifacts();
      setAuthorization(nextAuthorization);
      setEnrollmentMetadata(metadata);
      setArtifacts(nextArtifacts);
    } catch (cause) {
      if (nextAuthorization?.operation === operationRef.current) disposeOperation();
      setError((cause as { error?: string }).error || (cause instanceof Error ? cause.message : "zkAuth setup failed"));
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
        const credentialEnvelope = await services.encrypt(authorization, artifacts);
        const chainTxHash = await services.registerOnChain(authorization, enrollmentMetadata, artifacts.merkleRoot);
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
      const generated = await services.buildProof(artifacts, token, currentConfirmation.nonce);
      if (!generated) throw new Error("That code does not match the current 30-second window. Check that your phone's clock is set automatically, wait for a fresh code, and confirm again — your enrollment is still saved.");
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
      setError((cause as { error?: string }).error || (cause instanceof Error ? cause.message : "zkAuth enrollment failed"));
    } finally { setLoading(false); }
  };

  return (
    <div className="mx-auto max-w-2xl animate-fade-in">
      <div className="mb-8"><h1 className="text-title text-text">Enroll zkAuth</h1><p className="mt-1 text-sm text-text-muted">Generate a browser-local TOTP tree, then activate its independent Merkle-root factor.</p></div>
      <EnrollmentFactorGate
        protocol="zkAuth"
        view={factorState.view}
        focusRequest={factorState.focusRequest}
        onReload={() => void factorState.reload({ focus: true })}
        onRestart={restartEnrollment}
        onManage={() => navigate("/security")}
      >
        <Card padding="lg">
          {recoveryCodes ? (
            <div className="space-y-5">
              <h2 className="text-lg font-semibold text-text">Save your recovery codes</h2>
              <p className="text-sm text-text-muted">
                These are shown once. If you lose access to the bound MetaMask account, a recovery
                code is the only way to remove this factor and sign in again with your password.
              </p>
              <ul className="grid grid-cols-2 gap-2" aria-label="Recovery codes">
                {recoveryCodes.map((code) => (
                  <li key={code} className="rounded-lg bg-surface-muted px-3 py-2 text-center font-mono text-sm text-text">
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
                I have saved these codes
              </Button>
            </div>
          ) : !artifacts ? (
            <div className="space-y-5 text-center"><Activity className="mx-auto h-10 w-10 text-primary-500" /><p className="text-sm text-text-muted">MetaMask signs an enrollment proof before this browser creates the local zkAuth tree.</p><Button className="w-full" size="lg" loading={loading} onClick={prepare}>Prepare zkAuth</Button>{error && <p role="alert" className="text-sm text-danger-600">{error}</p>}</div>
          ) : (
            <form className="space-y-5" onSubmit={confirm}>
              <p className="text-sm text-text-muted">Scan this code with an authenticator app, then confirm its current six-digit code.</p>
              <div className="flex justify-center"><img src={artifacts.qrCode} alt="zkAuth QR code" className="h-48 w-48 rounded-xl bg-white p-3" /></div>
              <CodeBlock value={artifacts.otpauthUri} label="Authenticator URI" />
              <Input label="Authenticator code" inputMode="numeric" maxLength={6} value={token} onChange={(event) => setToken(event.target.value.replace(/\D/g, "").slice(0, 6))} required />
              {error && <p role="alert" className="text-sm text-danger-600">{error}</p>}
              <Button type="submit" className="w-full" size="lg" loading={loading} disabled={token.length !== 6}>Confirm zkAuth</Button>
            </form>
          )}
        </Card>
      </EnrollmentFactorGate>
    </div>
  );
}
