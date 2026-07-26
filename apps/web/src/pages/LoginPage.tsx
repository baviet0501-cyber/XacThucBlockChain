import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Fingerprint, KeyRound, Lock, Mail, ShieldCheck, Smartphone } from "lucide-react";
import type {
  FactorAuthenticationResponse,
  FactorInfo,
  LoginRequest,
  LoginResponse,
  PublicUser,
  ZkAuthChallengeResponse,
  ZkAuthLoginRotationRequest,
  ZkAuthRotateChallengeResponse,
  ZkAuthRotationSubmitRequest,
  ZkAuthVerifyChallengeResponse,
  ZkPassChallengeResponse,
  ZkProofData,
} from "@blockchain-mfa/shared";
import { authApi, zkauthApi, zkpassApi } from "../api";
import { BrandPanel } from "../components/auth/BrandPanel";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { Input } from "../components/ui/Input";
import { LocaleToggle } from "../components/ui/LocaleToggle";
import { useI18n } from "../hooks/useI18n";
import { authorizeWallet, injectedMetaMask, type WalletOperation } from "../wallet/mfaFlow";
import type { Eip1193Provider } from "../wallet/metamask";
import {
  decryptZkAuthEnvelope,
  decryptZkPassEnvelope,
  isRotatableZkAuthPayload,
  type ZkAuthFactorPayload,
  type ZkPassFactorPayload,
} from "../wallet/factorEnvelope";
import { createZkAuthRotationSubmission } from "../zkp/zkauthRotation";

type ZkPassProofInput = Pick<ZkPassChallengeResponse, "uid" | "nonce">;
type ZkAuthProofInput = Pick<ZkAuthVerifyChallengeResponse, "merkleRoot" | "nonce" | "timestep">;
type LoginAuthorization = {
  provider: Eip1193Provider;
  account: string;
  walletProofToken: string;
  operation?: WalletOperation;
};

export interface IndependentLoginServices {
  login(data: LoginRequest): Promise<LoginResponse>;
  authorize(challengeId: string, chainId: number): Promise<LoginAuthorization>;
  zkpassChallenge(data: { challengeId: string; factorId: string; walletProofToken: string }): Promise<ZkPassChallengeResponse>;
  zkpassVerify(data: { challengeId: string; factorId: string; proof: ZkProofData }): Promise<FactorAuthenticationResponse>;
  zkauthChallenge(data: { challengeId: string; factorId: string; walletProofToken: string }): Promise<ZkAuthChallengeResponse>;
  zkauthVerify(data: { challengeId: string; factorId: string; timestep: number; proof: ZkProofData }): Promise<FactorAuthenticationResponse>;
  resetFactors(data: { challengeId: string; recoveryCode: string }): Promise<{ status: string }>;
  zkauthRotateAndVerify(data: ZkAuthLoginRotationRequest): Promise<FactorAuthenticationResponse>;
  decryptZkPass(provider: Eip1193Provider, account: string, challenge: ZkPassChallengeResponse): Promise<ZkPassFactorPayload>;
  decryptZkAuth(provider: Eip1193Provider, account: string, challenge: ZkAuthVerifyChallengeResponse): Promise<ZkAuthFactorPayload & { treeJson: string }>;
  buildZkPassProof(input: ZkPassProofInput, secret: string): Promise<ZkProofData>;
  buildZkAuthProof(input: ZkAuthProofInput, token: string, treeJson: string): Promise<{ proof: ZkProofData; timestep: number } | null>;
  buildZkAuthRotation(
    authorization: LoginAuthorization,
    factorId: string,
    challenge: ZkAuthRotateChallengeResponse,
    token: string
  ): Promise<ZkAuthRotationSubmitRequest>;
}

const defaultServices: IndependentLoginServices = {
  login: authApi.login,
  authorize: (challengeId, chainId) => authorizeWallet(injectedMetaMask(), "login", chainId, { mfaChallengeId: challengeId }),
  zkpassChallenge: zkpassApi.createChallenge,
  zkpassVerify: zkpassApi.verify,
  zkauthChallenge: zkauthApi.createChallenge,
  zkauthVerify: zkauthApi.verify,
  zkauthRotateAndVerify: zkauthApi.rotateAndVerify,
  resetFactors: authApi.resetFactorsWithRecoveryCode,
  async decryptZkPass(provider, account, challenge) {
    const payload = await decryptZkPassEnvelope(provider, account, challenge.credentialEnvelope.ciphertext);
    if (payload.uid !== challenge.uid || payload.commitment !== challenge.commitment) {
      throw new Error("Decrypted ZKPass payload does not match the selected factor");
    }
    return payload;
  },
  async decryptZkAuth(provider, account, challenge) {
    const payload = await decryptZkAuthEnvelope(provider, account, challenge.credentialEnvelope.ciphertext);
    if (payload.merkleRoot !== challenge.merkleRoot || payload.baseStep !== challenge.baseStep) {
      throw new Error("This zkAuth factor changed while signing in — it may have rotated in another session. Start the sign-in again.");
    }
    if (payload.treeJson) return { ...payload, treeJson: payload.treeJson };
    if (!isRotatableZkAuthPayload(payload)) {
      throw new Error("Invalid zkAuth factor payload");
    }
    // New envelopes omit the tree; rebuild it from the secret at the payload's
    // own baseStep so the root matches the enrolled epoch.
    const { createZkAuthEpoch } = await import("../zkp/zkauth");
    const rebuilt = await createZkAuthEpoch(payload.totpSecret, payload.baseStep, payload.epoch);
    return { ...payload, treeJson: rebuilt.treeJson };
  },
  async buildZkPassProof({ uid, nonce }, secret) {
    const zkp = await import("../zkp");
    return zkp.generateRealZKPassProof(uid, nonce, secret);
  },
  async buildZkAuthProof(challenge, token, treeJson) {
    const zkauth = await import("../zkp/zkauth");
    return zkauth.generateZkAuthProofFromTree(treeJson, token, challenge);
  },
  buildZkAuthRotation(authorization, factorId, challenge, token) {
    return createZkAuthRotationSubmission({ authorization, factorId, challenge, token });
  },
};

interface LoginPageProps {
  onLogin: (accessToken: string, user: PublicUser) => void;
  services?: IndependentLoginServices;
}

function isZkFactor(factor: FactorInfo) {
  return factor.type === "zk_passwordless" || factor.type === "zk_totp";
}

function factorName(factor: FactorInfo) {
  return factor.type === "zk_passwordless" ? "ZKPass" : "zkAuth";
}

function factorIcon(factor: FactorInfo) {
  return factor.type === "zk_passwordless" ? Fingerprint : Smartphone;
}

export function LoginPage({ onLogin, services = defaultServices }: LoginPageProps) {
  const navigate = useNavigate();
  const { t } = useI18n();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [challengeId, setChallengeId] = useState<string | null>(null);
  const [factors, setFactors] = useState<FactorInfo[]>([]);
  const [selectedFactorId, setSelectedFactorId] = useState("");
  const [walletChainId, setWalletChainId] = useState<number | null>(null);
  const [totp, setTotp] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [showRecovery, setShowRecovery] = useState(false);
  const [recoveryCode, setRecoveryCode] = useState("");
  const [recoveryDone, setRecoveryDone] = useState(false);

  const selectedFactor = factors.find((factor) => factor.id === selectedFactorId) ?? factors[0];

  const complete = (result: FactorAuthenticationResponse) => {
    onLogin(result.accessToken, result.user);
    navigate("/");
  };

  const handlePasswordLogin = async (event: React.FormEvent) => {
    event.preventDefault();
    setLoading(true);
    setError("");
    const submittedPassword = password;
    setPassword("");
    try {
      const result = await services.login({ email, password: submittedPassword });
      if (result.status === "authenticated") {
        onLogin(result.accessToken, result.user);
        navigate("/");
        return;
      }
      const activeZkFactors = result.factors.filter((factor) => factor.status === "active" && isZkFactor(factor));
      if (!activeZkFactors.length) throw new Error("No active ZK factor is available for this account.");
      setChallengeId(result.challengeId);
      setWalletChainId(result.walletChainId);
      setFactors(activeZkFactors);
      setSelectedFactorId(activeZkFactors[0].id);
    } catch (cause) {
      setError((cause as { error?: string }).error || (cause instanceof Error ? cause.message : t("login.loginFailed")));
    } finally {
      setLoading(false);
    }
  };

  const verifySelectedFactor = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!challengeId || !selectedFactor || walletChainId === null) return;
    setLoading(true);
    setError("");
    let authorization: Awaited<ReturnType<IndependentLoginServices["authorize"]>> | undefined;
    let result: FactorAuthenticationResponse | undefined;
    try {
      authorization = await services.authorize(challengeId, walletChainId);
      const runWithWallet = <T,>(work: () => Promise<T>) => authorization?.operation?.run(work) ?? work();
      if (selectedFactor.type === "zk_passwordless") {
        const challenge = await runWithWallet(() => services.zkpassChallenge({ challengeId, factorId: selectedFactor.id, walletProofToken: authorization!.walletProofToken }));
        const payload = await runWithWallet(() => services.decryptZkPass(authorization!.provider, authorization!.account, challenge));
        const proof = await runWithWallet(() => services.buildZkPassProof(challenge, payload.secret));
        result = await runWithWallet(() => services.zkpassVerify({ challengeId, factorId: selectedFactor.id, proof }));
      } else {
        if (!/^\d{6}$/.test(totp)) throw new Error("Enter a six-digit authenticator code.");
        const challenge = await runWithWallet(() => services.zkauthChallenge({ challengeId, factorId: selectedFactor.id, walletProofToken: authorization!.walletProofToken }));
        if (challenge.mode === "rotate") {
          const submission = await runWithWallet(() => services.buildZkAuthRotation(
            authorization!,
            selectedFactor.id,
            challenge,
            totp
          ));
          result = await runWithWallet(() => services.zkauthRotateAndVerify({
            challengeId,
            ...submission,
          }));
        } else {
          const payload = await runWithWallet(() => services.decryptZkAuth(authorization!.provider, authorization!.account, challenge));
          const generated = await runWithWallet(() => services.buildZkAuthProof(challenge, totp, payload.treeJson));
          if (!generated) throw new Error("That code does not match the current time window — your phone's clock may be out of sync, or the code expired while MetaMask was open. Enter a fresh code and try again.");
          result = await runWithWallet(() => services.zkauthVerify({
            challengeId,
            factorId: selectedFactor.id,
            timestep: generated.timestep,
            proof: generated.proof,
          }));
        }
      }
    } catch (cause) {
      setError((cause as { error?: string }).error || (cause instanceof Error ? cause.message : "Verification failed"));
    } finally {
      authorization?.operation?.dispose();
      setLoading(false);
    }
    if (result) complete(result);
  };

  const redeemRecoveryCode = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!challengeId) return;
    setLoading(true);
    setError("");
    try {
      await services.resetFactors({ challengeId, recoveryCode });
      // No token comes back by design, so the user restarts from the password
      // form rather than landing in a session.
      setRecoveryDone(true);
      setRecoveryCode("");
      setFactors([]);
      setChallengeId(null);
    } catch (cause) {
      setError((cause as { error?: string }).error || "That recovery code was not accepted.");
    } finally {
      setLoading(false);
    }
  };

  if (challengeId && selectedFactor) {
    const Icon = factorIcon(selectedFactor);
    const isZkPass = selectedFactor.type === "zk_passwordless";
    return (
      <AuthShell>
        <Card padding="lg" className="animate-fade-in">
          <button
            className="mb-5 text-sm font-medium text-text-subtle hover:text-text"
            onClick={() => {
              setChallengeId(null);
              setFactors([]);
              setError("");
            }}
          >
            Back
          </button>
          <div className="mb-6 text-center">
            <Icon className="mx-auto mb-3 h-10 w-10 text-primary-500" />
            <h1 className="text-subtitle text-text">Choose a verification factor</h1>
            <p className="mt-1 text-sm text-text-muted">Complete one independent ZK protocol to sign in.</p>
          </div>
          {factors.length > 1 && (
            <div className="mb-5 grid gap-2 sm:grid-cols-2">
              {factors.map((factor) => (
                <Button
                  key={factor.id}
                  type="button"
                  variant={factor.id === selectedFactor.id ? "primary" : "outline"}
                  onClick={() => {
                    setSelectedFactorId(factor.id);
                    setError("");
                    setTotp("");
                  }}
                >
                  {factorName(factor)}
                </Button>
              ))}
            </div>
          )}
          <form className="space-y-4" onSubmit={verifySelectedFactor}>
            {isZkPass ? (
              <p className="rounded-lg border border-border-default bg-surface-card-hover p-3 text-sm text-text-muted">
                MetaMask will unlock the encrypted ZKPass secret for this sign-in.
              </p>
            ) : (
              <Input
                label="Authenticator code"
                inputMode="numeric"
                maxLength={6}
                value={totp}
                onChange={(event) => setTotp(event.target.value.replace(/\D/g, "").slice(0, 6))}
                required
              />
            )}
            {error && <p role="alert" className="text-sm text-danger-600">{error}</p>}
            <Button type="submit" className="w-full" size="lg" loading={loading}>
              {isZkPass ? "Verify with ZKPass" : "Verify with zkAuth"}
            </Button>
          </form>

          <div className="mt-5 border-t border-border-default pt-4">
            {!showRecovery ? (
              <button
                type="button"
                className="text-sm font-medium text-text-subtle hover:text-text"
                onClick={() => { setShowRecovery(true); setError(""); }}
              >
                Can't use any of these factors?
              </button>
            ) : (
              <form className="space-y-3" onSubmit={redeemRecoveryCode}>
                <p className="text-sm text-text-muted">
                  Enter a recovery code to remove your ZK factors. This does not sign you in — you
                  will sign in again with your password alone.
                </p>
                <Input
                  label="Recovery code"
                  value={recoveryCode}
                  onChange={(event) => setRecoveryCode(event.target.value.trim().toUpperCase())}
                  required
                />
                <Button type="submit" variant="outline" className="w-full" loading={loading}>
                  Remove factors and start over
                </Button>
              </form>
            )}
          </div>
        </Card>
      </AuthShell>
    );
  }

  return (
    <AuthShell>
      <Card padding="lg" className="animate-fade-in">
        <div className="mb-8">
          <h1 className="text-subtitle text-text">{t("login.welcome")}</h1>
          <p className="mt-1 text-sm text-text-muted">{t("login.subtitle")}</p>
        </div>
        {recoveryDone && (
          <p role="status" className="mb-4 rounded-lg border border-border-default bg-surface-card-hover p-3 text-sm text-text-muted">
            Your ZK factors were removed. Sign in with your email and password, then enroll a new
            factor from the security page.
          </p>
        )}
        <form className="space-y-4" onSubmit={handlePasswordLogin}>
          <Input label="Email" type="email" icon={Mail} value={email} onChange={(event) => setEmail(event.target.value)} required />
          <Input label="Password" type="password" icon={Lock} value={password} onChange={(event) => setPassword(event.target.value)} required />
          {error && <p role="alert" className="text-sm text-danger-600">{error}</p>}
          <Button type="submit" size="lg" className="w-full" loading={loading}>Sign in</Button>
        </form>
        <p className="mt-6 text-center text-sm text-text-muted">
          {t("login.noAccount")} <button className="font-semibold text-primary-600 hover:underline" onClick={() => navigate("/register")}>{t("login.createOne")}</button>
        </p>
        <p className="mt-3 text-center text-sm">
          <button className="font-semibold text-primary-600 hover:underline" onClick={() => navigate("/forgot-password")}>Forgot password?</button>
        </p>
      </Card>
    </AuthShell>
  );
}

function AuthShell({ children }: { children: React.ReactNode }) {
  return (
    <div className="relative flex min-h-screen">
      <BrandPanel title="Independent ZK authentication" subtitle="Choose ZKPass or zkAuth after your password is verified." />
      <div className="flex w-full items-center justify-center bg-bg p-6 lg:w-1/2"><div className="w-full max-w-[420px]">{children}</div></div>
      <div className="absolute right-4 top-4 z-20"><LocaleToggle /></div>
    </div>
  );
}
