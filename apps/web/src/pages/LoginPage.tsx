import React, { useEffect, useState } from "react";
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
import { FlowProgress, type FlowStep } from "../components/ui/FlowProgress";
import { Input } from "../components/ui/Input";
import { LocaleToggle } from "../components/ui/LocaleToggle";
import { TotpWindowMeter } from "../components/ui/TotpWindowMeter";
import { getInitialLocale, translateNow, useI18n } from "../hooks/useI18n";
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
  /**
   * Optional: begin fetching the proving code before the user asks for it.
   * Left optional so test doubles simply omit it and never pull the real
   * multi-megabyte vendor chunks into a harness run.
   */
  prefetchProver?(factorType: FactorInfo["type"]): void;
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
      // Thrown from module scope, outside the provider, so the locale is read
      // straight from storage rather than from context.
      throw new Error(translateNow(getInitialLocale(), "login.staleFactor"));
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
  prefetchProver(factorType) {
    // Poseidon's WASM and snarkjs together are the better part of a megabyte
    // gzipped. Fetching them only after Verify is pressed adds that download to
    // a wait the user already experiences as slow, so start it now and let the
    // browser cache serve it. Failures are ignored: the real import retries.
    if (factorType === "zk_totp") void import("../zkp/zkauth").catch(() => {});
    else void import("../zkp").catch(() => {});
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
  const [stage, setStage] = useState<string | null>(null);
  const [rotating, setRotating] = useState(false);

  const selectedFactor = factors.find((factor) => factor.id === selectedFactorId) ?? factors[0];

  // Warm the prover as soon as the factor is known, which is one screen and at
  // least a six-digit code before it is needed.
  const selectedFactorType = selectedFactor?.type;
  useEffect(() => {
    if (!selectedFactorType) return;
    services.prefetchProver?.(selectedFactorType);
  }, [selectedFactorType, services]);

  /**
   * The steps the user is about to live through. Whether the epoch has to be
   * renewed is only known once the server answers, so the list is rebuilt when
   * `rotating` flips rather than fixed up front.
   */
  const flowSteps = (): FlowStep[] => {
    const wallet: FlowStep = { id: "wallet", label: t("flow.wallet"), hint: t("flow.wallet.hint") };
    const challenge: FlowStep = { id: "challenge", label: t("flow.challenge") };
    const verify: FlowStep = { id: "verify", label: t("flow.verify") };
    if (rotating) {
      return [wallet, challenge, { id: "rotate", label: t("flow.rotate"), hint: t("flow.rotate.hint") }, verify];
    }
    return [
      wallet,
      challenge,
      { id: "decrypt", label: t("flow.decrypt"), hint: t("flow.decrypt.hint") },
      { id: "proof", label: t("flow.proof"), hint: t("flow.proof.hint") },
      verify,
    ];
  };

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
      if (!activeZkFactors.length) throw new Error(t("login.noFactorAvailable"));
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
    // Validate before touching the wallet: this check used to run after the SIWE
    // signature, so a mistyped code cost the user a MetaMask prompt to be told
    // the code was too short.
    if (selectedFactor.type === "zk_totp" && !/^\d{6}$/.test(totp)) {
      setError(t("login.codeTooShort"));
      return;
    }
    setLoading(true);
    setError("");
    setRotating(false);
    setStage("wallet");
    let authorization: Awaited<ReturnType<IndependentLoginServices["authorize"]>> | undefined;
    let result: FactorAuthenticationResponse | undefined;
    try {
      authorization = await services.authorize(challengeId, walletChainId);
      const runWithWallet = <T,>(work: () => Promise<T>) => authorization?.operation?.run(work) ?? work();
      if (selectedFactor.type === "zk_passwordless") {
        setStage("challenge");
        const challenge = await runWithWallet(() => services.zkpassChallenge({ challengeId, factorId: selectedFactor.id, walletProofToken: authorization!.walletProofToken }));
        setStage("decrypt");
        const payload = await runWithWallet(() => services.decryptZkPass(authorization!.provider, authorization!.account, challenge));
        setStage("proof");
        const proof = await runWithWallet(() => services.buildZkPassProof(challenge, payload.secret));
        setStage("verify");
        result = await runWithWallet(() => services.zkpassVerify({ challengeId, factorId: selectedFactor.id, proof }));
      } else {
        setStage("challenge");
        const challenge = await runWithWallet(() => services.zkauthChallenge({ challengeId, factorId: selectedFactor.id, walletProofToken: authorization!.walletProofToken }));
        if (challenge.mode === "rotate") {
          setRotating(true);
          setStage("rotate");
          const submission = await runWithWallet(() => services.buildZkAuthRotation(
            authorization!,
            selectedFactor.id,
            challenge,
            totp
          ));
          setStage("verify");
          result = await runWithWallet(() => services.zkauthRotateAndVerify({
            challengeId,
            ...submission,
          }));
        } else {
          setStage("decrypt");
          const payload = await runWithWallet(() => services.decryptZkAuth(authorization!.provider, authorization!.account, challenge));
          setStage("proof");
          const generated = await runWithWallet(() => services.buildZkAuthProof(challenge, totp, payload.treeJson));
          if (!generated) throw new Error(t("login.staleCode"));
          setStage("verify");
          result = await runWithWallet(() => services.zkauthVerify({
            challengeId,
            factorId: selectedFactor.id,
            timestep: generated.timestep,
            proof: generated.proof,
          }));
        }
      }
    } catch (cause) {
      // The stage is deliberately left where it failed, so the progress list
      // shows which step broke instead of collapsing back to nothing.
      setError((cause as { error?: string }).error || (cause instanceof Error ? cause.message : t("login.verifyFailed")));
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
      setStage(null);
    } catch (cause) {
      setError((cause as { error?: string }).error || t("login.recovery.rejected"));
    } finally {
      setLoading(false);
    }
  };

  if (challengeId && selectedFactor) {
    const Icon = factorIcon(selectedFactor);
    const isZkPass = selectedFactor.type === "zk_passwordless";
    return (
      <AuthShell>
        <Card variant="elevated" padding="lg" className="animate-fade-in">
          <button
            className="mb-5 text-sm font-medium text-text-subtle hover:text-text"
            onClick={() => {
              setChallengeId(null);
              setFactors([]);
              setError("");
              setStage(null);
              setTotp("");
              setShowRecovery(false);
            }}
          >
            {t("common.back")}
          </button>
          <div className="mb-6 text-center">
            <Icon className="mx-auto mb-3 h-10 w-10 text-primary-500" />
            <h1 className="text-subtitle text-text">{t("login.chooseMethod")}</h1>
            <p className="mt-1 text-sm text-text-muted">{t("login.mfaLead")}</p>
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
                    setStage(null);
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
                {t("login.zkpassPrompt")}
              </p>
            ) : (
              <div className="space-y-2.5">
                <Input
                  label={t("login.factorName.totp")}
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  value={totp}
                  onChange={(event) => setTotp(event.target.value.replace(/\D/g, "").slice(0, 6))}
                  required
                />
                {/* Stops ticking once the flow starts: the code is already
                    captured, so a countdown would only add false urgency. */}
                <TotpWindowMeter active={!loading} />
              </div>
            )}
            <FlowProgress steps={flowSteps()} activeId={stage} failed={Boolean(error)} />
            {error && (
              <p role="alert" className="text-sm text-danger-600">{error}</p>
            )}
            <Button type="submit" className="w-full" size="lg" loading={loading}>
              {t("login.verifyWith", { factor: factorName(selectedFactor) })}
            </Button>
          </form>

          <div className="mt-5 border-t border-border-default pt-4">
            {!showRecovery ? (
              <button
                type="button"
                className="text-sm font-medium text-text-subtle hover:text-text"
                onClick={() => { setShowRecovery(true); setError(""); setStage(null); }}
              >
                {t("login.recovery.open")}
              </button>
            ) : (
              <form className="space-y-3" onSubmit={redeemRecoveryCode}>
                <p className="text-sm text-text-muted">{t("login.recovery.explain")}</p>
                <Input
                  label={t("login.recovery.label")}
                  value={recoveryCode}
                  onChange={(event) => setRecoveryCode(event.target.value.trim().toUpperCase())}
                  required
                />
                <Button type="submit" variant="outline" className="w-full" loading={loading}>
                  {t("login.recovery.submit")}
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
      <Card variant="elevated" padding="lg" className="animate-fade-in">
        <div className="mb-8">
          <h1 className="text-subtitle text-text">{t("login.welcome")}</h1>
          <p className="mt-1 text-sm text-text-muted">{t("login.subtitle")}</p>
        </div>
        {recoveryDone && (
          <p role="status" className="mb-4 rounded-lg border border-border-default bg-surface-card-hover p-3 text-sm text-text-muted">
            {t("login.recovery.done")}
          </p>
        )}
        <form className="space-y-4" onSubmit={handlePasswordLogin}>
          <Input
            label={t("login.email")}
            type="email"
            icon={Mail}
            autoComplete="email"
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            required
          />
          <Input
            label={t("login.password")}
            type="password"
            icon={Lock}
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
          />
          {error && <p role="alert" className="text-sm text-danger-600">{error}</p>}
          <Button type="submit" size="lg" className="w-full" loading={loading}>{t("login.signIn")}</Button>
        </form>
        <p className="mt-6 text-center text-sm text-text-muted">
          {t("login.noAccount")} <button className="font-semibold text-primary-600 hover:underline" onClick={() => navigate("/register")}>{t("login.createOne")}</button>
        </p>
        <p className="mt-3 text-center text-sm">
          <button className="font-semibold text-primary-600 hover:underline" onClick={() => navigate("/forgot-password")}>{t("login.forgotPassword")}</button>
        </p>
      </Card>
    </AuthShell>
  );
}

function AuthShell({ children }: { children: React.ReactNode }) {
  return (
    <div className="relative flex min-h-screen overflow-hidden bg-bg">
      <BrandPanel title="Independent ZK authentication" subtitle="Choose ZKPass or zkAuth after your password is verified." />
      <div className="relative flex w-full items-center justify-center overflow-hidden bg-bg p-6 lg:w-1/2">
        <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(circle_at_15%_20%,rgba(99,102,241,0.12),transparent_32%),radial-gradient(circle_at_85%_80%,rgba(6,182,212,0.10),transparent_30%)]" />
        <div className="relative w-full max-w-[420px]">{children}</div>
      </div>
      <div className="absolute right-4 top-4 z-20"><LocaleToggle /></div>
    </div>
  );
}
