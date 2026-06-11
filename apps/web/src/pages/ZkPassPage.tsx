import { FormEvent, useState } from "react";
import { Fingerprint, ShieldCheck, ShieldX, KeyRound, Clipboard, CheckCircle2, RefreshCcw } from "lucide-react";
import { Card, CardHeader, Button, Input, EmptyState } from "../components/ui";
import { apiRequest, ApiError } from "../api";
import {
  buildPoseidonCommitment,
  enrollFactor,
  generateIdentitySecret,
  generateProof,
  requestChallenge,
  verifyProofRequest,
  type Groth16Proof,
  type ZkPassChallengeResponse
} from "../zkpass";
import type { SessionState, VerifyResponse } from "../types";

const shortHash = (v: string) => `${v.slice(0, 10)}...${v.slice(-8)}`;
const formatDate = (v: string) => new Intl.DateTimeFormat("vi-VN", { dateStyle: "short", timeStyle: "medium" }).format(new Date(v));

const zkPassStorageKey = "blockchain-mfa-zkpass-secret";

type ZkPassLocalState = {
  identitySecret: string;
  identityCommitment: string;
};

interface ZkPassPageProps {
  apiBase: string;
  session: SessionState | null;
  onLogin: (session: SessionState) => void;
}

export function ZkPassPage({ apiBase, session, onLogin }: ZkPassPageProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [zkPassState, setZkPassState] = useState<ZkPassLocalState | null>(() => {
    const raw = localStorage.getItem(zkPassStorageKey);
    return raw ? (JSON.parse(raw) as ZkPassLocalState) : null;
  });
  const [mnemonicInput, setMnemonicInput] = useState("");
  const [email, setEmail] = useState("");
  const [challenge, setChallenge] = useState<ZkPassChallengeResponse | null>(null);
  const [enrollResult, setEnrollResult] = useState<{ factorId: string; circuitVersion: string } | null>(null);

  const persist = (next: ZkPassLocalState | null) => {
    setZkPassState(next);
    if (next) {
      localStorage.setItem(zkPassStorageKey, JSON.stringify(next));
    } else {
      localStorage.removeItem(zkPassStorageKey);
    }
  };

  const generateIdentity = async () => {
    setBusy(true);
    setError(null);
    try {
      const identitySecret = generateIdentitySecret();
      const identityCommitment = await buildPoseidonCommitment(identitySecret);
      persist({ identitySecret, identityCommitment });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Tạo identity thất bại");
    } finally {
      setBusy(false);
    }
  };

  const importSecret = async () => {
    const trimmed = mnemonicInput.trim().replace(/^0x/i, "").toLowerCase();
    if (!trimmed) {
      setError("Hãy dán identity secret.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const identityCommitment = await buildPoseidonCommitment(trimmed);
      persist({ identitySecret: trimmed, identityCommitment });
      setMnemonicInput("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Nạp secret thất bại");
    } finally {
      setBusy(false);
    }
  };

  const forget = () => {
    persist(null);
    setEnrollResult(null);
  };

  const enroll = async () => {
    if (!session?.accessToken) {
      setError("Cần đăng nhập TOTP trước khi enroll.");
      return;
    }
    if (!zkPassState) {
      setError("Hãy tạo identity secret trước.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const payload = await enrollFactor(apiBase, session.accessToken, {
        identityCommitment: zkPassState.identityCommitment,
        circuitVersion: "v1",
        label: "ZKPass"
      });
      setEnrollResult({ factorId: payload.factorId, circuitVersion: payload.circuit.version });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Enroll thất bại");
    } finally {
      setBusy(false);
    }
  };

  const requestChallengeAction = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const payload = await requestChallenge(apiBase, {
        email: email || undefined,
        identityCommitment: zkPassState?.identityCommitment
      });
      setChallenge(payload);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Yêu cầu challenge thất bại");
    } finally {
      setBusy(false);
    }
  };

  const verifyAction = async () => {
    if (!challenge) return;
    const secret = zkPassState?.identitySecret;
    if (!secret) {
      setError("Cần identity secret để tạo proof.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const identityCommitment = await buildPoseidonCommitment(secret);
      const expiresAtSeconds = Math.floor(new Date(challenge.expiresAt).getTime() / 1000).toString();
      const { proof, publicSignals } = await generateProof({
        identitySecret: secret,
        identityCommitment,
        nonce: challenge.nonce,
        audienceHash: challenge.audienceHash,
        expiresAt: expiresAtSeconds,
        wasmUrl: "/circuits/zkpass/zkpass.wasm",
        zkeyUrl: "/circuits/zkpass/zkpass_final.zkey"
      });
      const verifyPayload = await verifyProofRequest<VerifyResponse>(apiBase, {
        challengeId: challenge.challengeId,
        proof: proof as Groth16Proof,
        publicSignals
      });
      onLogin(verifyPayload);
      setChallenge(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Verify proof thất bại");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid grid-cols-[minmax(280px,430px)_minmax(320px,1fr)] gap-4 items-start max-lg:grid-cols-1">
      <Card>
        <CardHeader icon={<Fingerprint size={20} />} title="Identity secret" />
        <p className="text-sm text-text-muted mb-4">
          Identity secret được tạo và lưu trên trình duyệt. Server chỉ giữ Poseidon commitment, không thấy secret.
        </p>
        {error && <p className="text-sm text-danger mb-3">{error}</p>}
        {zkPassState ? (
          <div className="grid gap-3.5">
            <Input label="Commitment" readOnly value={zkPassState.identityCommitment} className="font-mono text-xs" />
            <Input label="Identity secret (lưu offline)" readOnly value={zkPassState.identitySecret} className="font-mono text-xs" />
            <div className="flex gap-2">
              <Button variant="secondary" type="button" icon={<Clipboard size={18} />} onClick={() => navigator.clipboard.writeText(zkPassState.identitySecret)}>
                Sao chép secret
              </Button>
              <Button variant="secondary" type="button" icon={<ShieldX size={18} />} onClick={forget}>
                Xóa khỏi trình duyệt
              </Button>
            </div>
            <Button type="button" loading={busy} disabled={!session} icon={<ShieldCheck size={18} />} onClick={enroll}>
              Enroll ZKPass factor
            </Button>
            {!session && <small className="text-sm text-text-muted">Cần đăng nhập TOTP trước khi enroll.</small>}
            {enrollResult && (
              <small className="text-sm">
                Factor <code className="font-mono">{shortHash(enrollResult.factorId)}</code> đã active (circuit {enrollResult.circuitVersion}).
              </small>
            )}
          </div>
        ) : (
          <div className="grid gap-3.5">
            <Button type="button" loading={busy} icon={<KeyRound size={18} />} onClick={generateIdentity}>
              Tạo identity secret mới
            </Button>
            <Input
              label="Hoặc nhập identity secret đã có (hex)"
              placeholder="0x..."
              value={mnemonicInput}
              onChange={e => setMnemonicInput(e.target.value)}
            />
            <Button variant="secondary" type="button" loading={busy} icon={<CheckCircle2 size={18} />} onClick={importSecret}>
              Nạp identity secret
            </Button>
          </div>
        )}
      </Card>

      <Card>
        <CardHeader icon={<ShieldCheck size={20} />} title="Đăng nhập passwordless" />
        <form className="grid gap-3.5" onSubmit={requestChallengeAction}>
          <Input
            label="Email (tùy chọn)"
            type="email"
            autoComplete="email"
            value={email}
            onChange={e => setEmail(e.target.value)}
          />
          <Button variant="secondary" type="submit" loading={busy} icon={<RefreshCcw size={18} />}>
            Yêu cầu challenge
          </Button>
        </form>

        {challenge ? (
          <div className="grid gap-3.5 mt-4">
            <div className="grid place-items-start gap-2 p-4 border border-dashed border-border rounded-xl text-left">
              <span className="text-sm text-text-muted">Challenge</span>
              <strong className="font-mono text-sm">{shortHash(challenge.challengeId)}</strong>
              <small className="text-sm text-text-muted">Nonce {shortHash(challenge.nonce)}</small>
              <small className="text-sm text-warning">Hết hạn {formatDate(challenge.expiresAt)}</small>
            </div>
            <Button type="button" loading={busy} disabled={!zkPassState} icon={<Fingerprint size={18} />} onClick={verifyAction}>
              Tạo proof và đăng nhập
            </Button>
            {!zkPassState && <small className="text-sm text-text-muted">Cần identity secret trong trình duyệt.</small>}
          </div>
        ) : (
          <div className="mt-4">
            <EmptyState icon={<Fingerprint size={36} />} title="Challenge sẽ xuất hiện sau khi yêu cầu" compact />
          </div>
        )}
      </Card>
    </div>
  );
}
