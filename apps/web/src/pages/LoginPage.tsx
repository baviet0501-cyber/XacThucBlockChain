import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Fingerprint, KeyRound, Lock, Mail, ShieldCheck, Smartphone } from "lucide-react";
import type { FactorAuthenticationResponse, FactorInfo, LoginRequest, LoginResponse, PublicUser, ZkAuthChallengeResponse, ZkPassChallengeResponse, ZkProofData } from "@blockchain-mfa/shared";
import { authApi, zkauthApi, zkpassApi } from "../api";
import { BrandPanel } from "../components/auth/BrandPanel";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { Input } from "../components/ui/Input";
import { LocaleToggle } from "../components/ui/LocaleToggle";
import { useI18n } from "../hooks/useI18n";
import { deriveZkPassSecret } from "../crypto/zkpassSecret";
import { loadZkAuthTree } from "../zkp/zkauthStore";

type ZkPassProofInput = Pick<ZkPassChallengeResponse, "uid" | "nonce">;
type ZkAuthProofInput = Pick<ZkAuthChallengeResponse, "merkleRoot" | "nonce" | "timestep">;

export interface IndependentLoginServices {
  login(data: LoginRequest): Promise<LoginResponse>;
  zkpassChallenge(data: { uid: string; challengeId: string }): Promise<ZkPassChallengeResponse>;
  zkpassVerify(data: { challengeId: string; factorId: string; proof: ZkProofData }): Promise<FactorAuthenticationResponse>;
  zkauthChallenge(data: { challengeId: string; factorId: string }): Promise<ZkAuthChallengeResponse>;
  zkauthVerify(data: { challengeId: string; factorId: string; timestep: number; proof: ZkProofData }): Promise<FactorAuthenticationResponse>;
  buildZkPassProof(input: ZkPassProofInput, passphrase: string): Promise<ZkProofData>;
  buildZkAuthProof(input: ZkAuthProofInput, token: string): Promise<{ proof: ZkProofData; timestep: number } | null>;
}

const defaultServices: IndependentLoginServices = {
  login: authApi.login,
  zkpassChallenge: zkpassApi.createChallenge,
  zkpassVerify: zkpassApi.verify,
  zkauthChallenge: zkauthApi.createChallenge,
  zkauthVerify: zkauthApi.verify,
  async buildZkPassProof({ uid, nonce }, passphrase) {
    const secret = await deriveZkPassSecret(uid, passphrase);
    const zkp = await import("../zkp");
    return zkp.generateRealZKPassProof(uid, nonce, secret);
  },
  async buildZkAuthProof(challenge, token) {
    const treeJson = loadZkAuthTree(challenge.merkleRoot);
    if (!treeJson) throw new Error("This browser does not have the local zkAuth tree. Re-enroll zkAuth on this device.");
    const zkauth = await import("../zkp/zkauth");
    return zkauth.generateZkAuthProofFromTree(treeJson, token, challenge);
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
  const [zkPassphrase, setZkPassphrase] = useState("");
  const [totp, setTotp] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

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
    if (!challengeId || !selectedFactor) return;
    setLoading(true);
    setError("");
    try {
      if (selectedFactor.type === "zk_passwordless") {
        const challenge = await services.zkpassChallenge({ uid: email, challengeId });
        const proof = await services.buildZkPassProof(challenge, zkPassphrase);
        complete(await services.zkpassVerify({ challengeId, factorId: selectedFactor.id, proof }));
      } else {
        if (!/^\d{6}$/.test(totp)) throw new Error("Enter a six-digit authenticator code.");
        const challenge = await services.zkauthChallenge({ challengeId, factorId: selectedFactor.id });
        const generated = await services.buildZkAuthProof(challenge, totp);
        if (!generated) throw new Error("The authenticator code is invalid for this zkAuth tree.");
        complete(await services.zkauthVerify({
          challengeId,
          factorId: selectedFactor.id,
          timestep: generated.timestep,
          proof: generated.proof,
        }));
      }
    } catch (cause) {
      setError((cause as { error?: string }).error || (cause instanceof Error ? cause.message : "Verification failed"));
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
                    setZkPassphrase("");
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
              <Input
                label="ZKPass passphrase"
                type="password"
                value={zkPassphrase}
                onChange={(event) => setZkPassphrase(event.target.value)}
                required
                hint="Derived locally and never sent to the API."
              />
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
