import { FormEvent, useState } from "react";
import { KeyRound, Smartphone, ShieldCheck, CheckCircle2 } from "lucide-react";
import { Card, CardHeader, Button, Input } from "../components/ui";
import { apiRequest, ApiError } from "../api";
import type { LoginResponse, VerifyResponse, SessionState } from "../types";

const shortHash = (v: string) => `${v.slice(0, 10)}...${v.slice(-8)}`;
const formatDate = (v: string) => new Intl.DateTimeFormat("vi-VN", { dateStyle: "short", timeStyle: "medium" }).format(new Date(v));

interface LoginPageProps {
  apiBase: string;
  session: SessionState | null;
  onLogin: (session: SessionState) => void;
}

export function LoginPage({ apiBase, session, onLogin }: LoginPageProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState({ email: "", password: "" });
  const [challenge, setChallenge] = useState<LoginResponse | null>(null);
  const [token, setToken] = useState("");

  const login = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const payload = await apiRequest<LoginResponse>(apiBase, "/v1/auth/login", {
        method: "POST",
        body: JSON.stringify(form)
      });
      setChallenge(payload);
      setToken("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Đăng nhập thất bại");
    } finally {
      setBusy(false);
    }
  };

  const verify = async (e: FormEvent) => {
    e.preventDefault();
    if (!challenge) return;
    setBusy(true);
    setError(null);
    try {
      const payload = await apiRequest<VerifyResponse>(apiBase, "/v1/auth/mfa/verify", {
        method: "POST",
        body: JSON.stringify({ challengeId: challenge.challengeId, token })
      });
      onLogin(payload);
      setChallenge(null);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Xác minh thất bại");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid grid-cols-[minmax(280px,430px)_minmax(320px,1fr)] gap-4 items-start max-lg:grid-cols-1">
      <Card>
        <CardHeader icon={<KeyRound size={20} />} title="Mật khẩu" />
        <form className="grid gap-3.5" onSubmit={login}>
          <Input label="Email" type="email" autoComplete="email" value={form.email} onChange={e => setForm({ ...form, email: e.target.value })} required />
          <Input label="Mật khẩu" type="password" autoComplete="current-password" value={form.password} onChange={e => setForm({ ...form, password: e.target.value })} required />
          {error && <p className="text-sm text-danger">{error}</p>}
          <Button type="submit" loading={busy} icon={<ShieldCheck size={18} />}>Tiếp tục</Button>
        </form>
      </Card>

      <Card>
        <CardHeader icon={<Smartphone size={20} />} title="Mã TOTP" />
        {challenge ? (
          <form className="grid gap-3.5" onSubmit={verify}>
            <div className="grid place-items-start gap-2.5 min-h-[110px] p-5 border border-dashed border-border rounded-xl text-left">
              <span className="text-text-muted text-sm">{challenge.user.displayName}</span>
              <strong className="text-text">{challenge.user.email}</strong>
              <small className="text-warning font-bold text-sm">Hết hạn {formatDate(challenge.expiresAt)}</small>
            </div>
            <Input label="Mã 6 số" autoFocus inputMode="numeric" maxLength={7} placeholder="123 456" value={token} onChange={e => setToken(e.target.value)} required />
            <Button type="submit" loading={busy} icon={<CheckCircle2 size={18} />}>Xác minh</Button>
          </form>
        ) : session ? (
          <div className="grid place-items-center gap-2.5 min-h-56 border border-dashed border-border rounded-xl text-success">
            <CheckCircle2 size={36} />
            <strong>{session.user.displayName}</strong>
            <code className="font-mono text-xs">{shortHash(session.accessToken)}</code>
            <span className="text-sm text-text-muted">{session.audit ? shortHash(session.audit.eventHash) : "Session refreshed"}</span>
          </div>
        ) : (
          <div className="grid place-items-center gap-3 min-h-56 border border-dashed border-border rounded-xl text-text-muted">
            <Smartphone size={36} className="opacity-50" />
            <span>Challenge sẽ xuất hiện tại đây</span>
          </div>
        )}
      </Card>
    </div>
  );
}
