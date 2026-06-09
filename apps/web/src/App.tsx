import { FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import {
  CheckCircle2,
  Clipboard,
  KeyRound,
  Link2,
  LogOut,
  QrCode,
  RefreshCcw,
  Server,
  ShieldCheck,
  ShieldX,
  Smartphone,
  UserPlus
} from "lucide-react";
import { ApiError, apiRequest, getDefaultApiBase } from "./api";

type View = "enroll" | "login" | "security" | "audits";

type PublicUser = {
  id: string;
  email: string;
  displayName: string;
  roles: string[];
  mfaEnabled: boolean;
  createdAt: string;
  lastLoginAt?: string;
};

type RegisterResponse = {
  user: PublicUser;
  factorId: string;
  otpAuthUrl: string;
  manualSecret: string;
  qrCodeDataUrl: string;
};

type ConfirmResponse = {
  user: PublicUser;
  recoveryCodes: string[];
};

type LoginResponse = {
  challengeId: string;
  expiresAt: string;
  user: PublicUser;
};

type Audit = {
  id: string;
  userId?: string;
  eventType: string;
  eventHash: string;
  txHash: string;
  outcome: "success" | "failure";
  reason?: string;
  occurredAt: string;
  chainMode: "evm" | "simulated" | "failed";
  anchorStatus: "queued" | "anchored" | "simulated" | "failed";
  blockNumber?: number;
};

type TokenPair = {
  accessToken: string;
  refreshToken: string;
  tokenType: "Bearer";
  expiresIn: number;
  refreshExpiresAt: string;
};

type VerifyResponse = TokenPair & {
  user: PublicUser;
  audit: Audit;
};

type RefreshResponse = TokenPair & {
  user: PublicUser;
};

type OverviewResponse = {
  user: PublicUser;
  factors: Array<{
    id: string;
    type: string;
    status: string;
    confirmedAt?: string;
    revokedAt?: string;
    createdAt: string;
  }>;
  activeSessions: number;
  latestEvents: Audit[];
};

type SessionState = TokenPair & {
  user: PublicUser;
  audit?: Audit;
};

const sessionStorageKey = "blockchain-mfa-session";

const shortHash = (value: string) => `${value.slice(0, 10)}...${value.slice(-8)}`;

const formatDate = (value: string) =>
  new Intl.DateTimeFormat("vi-VN", {
    dateStyle: "short",
    timeStyle: "medium"
  }).format(new Date(value));

const navItems: Array<{ id: View; label: string; icon: typeof UserPlus }> = [
  { id: "enroll", label: "Đăng ký MFA", icon: UserPlus },
  { id: "login", label: "Đăng nhập", icon: KeyRound },
  { id: "security", label: "Security", icon: ShieldCheck },
  { id: "audits", label: "Audit trail", icon: Link2 }
];

function App() {
  const [view, setView] = useState<View>("enroll");
  const [apiBase, setApiBase] = useState(getDefaultApiBase);
  const [apiDraft, setApiDraft] = useState(apiBase);
  const [health, setHealth] = useState<"checking" | "online" | "offline">("checking");
  const [message, setMessage] = useState<{ kind: "success" | "error" | "info"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [registerForm, setRegisterForm] = useState({ displayName: "", email: "", password: "" });
  const [registration, setRegistration] = useState<RegisterResponse | null>(null);
  const [confirmToken, setConfirmToken] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);
  const [loginForm, setLoginForm] = useState({ email: "", password: "" });
  const [challenge, setChallenge] = useState<LoginResponse | null>(null);
  const [loginToken, setLoginToken] = useState("");
  const [session, setSession] = useState<SessionState | null>(() => {
    const raw = localStorage.getItem(sessionStorageKey);
    return raw ? (JSON.parse(raw) as SessionState) : null;
  });
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [audits, setAudits] = useState<Audit[]>([]);

  const stats = useMemo(() => {
    const success = audits.filter((audit) => audit.outcome === "success").length;
    const anchored = audits.filter((audit) => audit.chainMode === "evm").length;

    return { total: audits.length, success, anchored };
  }, [audits]);

  const setNotice = (kind: "success" | "error" | "info", text: string) => setMessage({ kind, text });

  const saveSession = (nextSession: SessionState | null) => {
    setSession(nextSession);

    if (nextSession) {
      localStorage.setItem(sessionStorageKey, JSON.stringify(nextSession));
      return;
    }

    localStorage.removeItem(sessionStorageKey);
    setOverview(null);
  };

  const handleError = (error: unknown) => {
    if (error instanceof ApiError) {
      setNotice("error", error.message);
      return;
    }

    setNotice("error", "Không kết nối được API.");
  };

  const checkHealth = useCallback(async () => {
    setHealth("checking");
    try {
      const payload = await apiRequest<{ ok: boolean; dependencies?: { database?: string; redis?: string } }>(
        apiBase,
        "/health"
      );
      setHealth(payload.ok && payload.dependencies?.database === "online" ? "online" : "offline");
    } catch {
      setHealth("offline");
    }
  }, [apiBase]);

  const refreshAudits = useCallback(async () => {
    try {
      const payload = await apiRequest<{ events: Audit[] }>(apiBase, "/v1/audit/events");
      setAudits(payload.events);
    } catch (error) {
      handleError(error);
    }
  }, [apiBase]);

  const loadOverview = useCallback(async () => {
    if (!session?.accessToken) {
      return;
    }

    try {
      const payload = await apiRequest<OverviewResponse>(apiBase, "/v1/auth/me", { token: session.accessToken });
      setOverview(payload);
    } catch (error) {
      handleError(error);
    }
  }, [apiBase, session?.accessToken]);

  useEffect(() => {
    checkHealth();
    refreshAudits();
  }, [checkHealth, refreshAudits]);

  useEffect(() => {
    if (view === "audits") {
      refreshAudits();
    }

    if (view === "security") {
      loadOverview();
    }
  }, [loadOverview, refreshAudits, view]);

  useEffect(() => {
    const refreshStoredSession = async () => {
      if (!session?.refreshToken) {
        return;
      }

      try {
        const payload = await apiRequest<RefreshResponse>(apiBase, "/v1/auth/refresh", {
          method: "POST",
          body: JSON.stringify({ refreshToken: session.refreshToken })
        });
        saveSession({ ...payload });
      } catch {
        saveSession(null);
      }
    };

    refreshStoredSession();
    // Run only once per API base change to rotate a stored token.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [apiBase]);

  const saveApiBase = () => {
    const nextApiBase = apiDraft.trim().replace(/\/$/, "");
    localStorage.setItem("blockchain-mfa-api", nextApiBase);
    setApiBase(nextApiBase);
    setNotice("info", "Đã cập nhật API endpoint.");
  };

  const register = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setMessage(null);

    try {
      const payload = await apiRequest<RegisterResponse>(apiBase, "/v1/auth/register", {
        method: "POST",
        body: JSON.stringify(registerForm)
      });
      setRegistration(payload);
      setRecoveryCodes([]);
      setConfirmToken("");
      setNotice("success", "Đã tạo QR cho Google Authenticator.");
    } catch (error) {
      handleError(error);
    } finally {
      setBusy(false);
    }
  };

  const confirmRegistration = async (event: FormEvent) => {
    event.preventDefault();

    if (!registration) {
      return;
    }

    setBusy(true);
    setMessage(null);

    try {
      const payload = await apiRequest<ConfirmResponse>(apiBase, "/v1/auth/mfa/enroll/confirm", {
        method: "POST",
        body: JSON.stringify({ userId: registration.user.id, factorId: registration.factorId, token: confirmToken })
      });
      setRegistration((current) => (current ? { ...current, user: payload.user } : current));
      setRecoveryCodes(payload.recoveryCodes);
      setNotice("success", "MFA đã được kích hoạt.");
      refreshAudits();
    } catch (error) {
      handleError(error);
      refreshAudits();
    } finally {
      setBusy(false);
    }
  };

  const login = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setMessage(null);
    saveSession(null);

    try {
      const payload = await apiRequest<LoginResponse>(apiBase, "/v1/auth/login", {
        method: "POST",
        body: JSON.stringify(loginForm)
      });
      setChallenge(payload);
      setLoginToken("");
      setNotice("success", "Mật khẩu hợp lệ, nhập mã xác thực.");
    } catch (error) {
      handleError(error);
      refreshAudits();
    } finally {
      setBusy(false);
    }
  };

  const verifyLogin = async (event: FormEvent) => {
    event.preventDefault();

    if (!challenge) {
      return;
    }

    setBusy(true);
    setMessage(null);

    try {
      const payload = await apiRequest<VerifyResponse>(apiBase, "/v1/auth/mfa/verify", {
        method: "POST",
        body: JSON.stringify({ challengeId: challenge.challengeId, token: loginToken })
      });
      saveSession(payload);
      setChallenge(null);
      setNotice("success", "Đăng nhập thành công.");
      refreshAudits();
    } catch (error) {
      handleError(error);
      refreshAudits();
    } finally {
      setBusy(false);
    }
  };

  const logout = async () => {
    if (!session) {
      return;
    }

    try {
      await apiRequest(apiBase, "/v1/auth/logout", {
        method: "POST",
        token: session.accessToken,
        body: JSON.stringify({ refreshToken: session.refreshToken })
      });
    } catch {
      // Local logout should still clear the browser session if the API is temporarily unavailable.
    }

    saveSession(null);
    setNotice("info", "Đã đăng xuất.");
  };

  const copyText = async (text: string, label: string) => {
    await navigator.clipboard.writeText(text);
    setNotice("info", `Đã sao chép ${label}.`);
  };

  return (
    <main className="app-shell">
      <aside className="sidebar" aria-label="Điều hướng">
        <div className="brand">
          <span className="brand-mark">
            <ShieldCheck size={24} aria-hidden="true" />
          </span>
          <div>
            <strong>Blockchain MFA</strong>
            <span>Xác thực đa nhân tố</span>
          </div>
        </div>

        <nav className="nav-list">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <button
                className={view === item.id ? "nav-item active" : "nav-item"}
                key={item.id}
                onClick={() => setView(item.id)}
                type="button"
              >
                <Icon size={18} aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <section className="connection-panel" aria-label="API endpoint">
          <div className="panel-heading compact">
            <Server size={18} aria-hidden="true" />
            <span>API</span>
          </div>
          <div className="api-row">
            <input
              aria-label="API endpoint"
              value={apiDraft}
              onChange={(event) => setApiDraft(event.target.value)}
            />
            <button className="icon-button" type="button" onClick={saveApiBase} title="Lưu API endpoint">
              <CheckCircle2 size={18} aria-hidden="true" />
            </button>
          </div>
          <button className="status-button" onClick={checkHealth} type="button">
            {health === "online" ? <CheckCircle2 size={16} /> : <ShieldX size={16} />}
            <span>{health === "checking" ? "Đang kiểm tra" : health === "online" ? "Online" : "Offline"}</span>
          </button>
          {session && (
            <button className="status-button" onClick={logout} type="button">
              <LogOut size={16} />
              <span>Logout</span>
            </button>
          )}
        </section>
      </aside>

      <section className="workspace">
        <header className="topbar">
          <div>
            <p className="eyebrow">MFA + immutable audit</p>
            <h1>
              {view === "enroll"
                ? "Đăng ký thiết bị"
                : view === "login"
                  ? "Đăng nhập MFA"
                  : view === "security"
                    ? "Security Overview"
                    : "Nhật ký xác thực"}
            </h1>
          </div>
          <div className="metrics" aria-label="Thống kê audit">
            <Metric label="Audit" value={stats.total} tone="blue" />
            <Metric label="Thành công" value={stats.success} tone="green" />
            <Metric label="On-chain" value={stats.anchored} tone="amber" />
          </div>
        </header>

        {message && <div className={`notice ${message.kind}`}>{message.text}</div>}

        {view === "enroll" && (
          <div className="content-grid enroll-grid">
            <section className="panel">
              <div className="panel-heading">
                <UserPlus size={20} aria-hidden="true" />
                <h2>Tài khoản</h2>
              </div>
              <form className="stack" onSubmit={register}>
                <label>
                  Họ tên
                  <input
                    autoComplete="name"
                    value={registerForm.displayName}
                    onChange={(event) => setRegisterForm({ ...registerForm, displayName: event.target.value })}
                    required
                  />
                </label>
                <label>
                  Email
                  <input
                    autoComplete="email"
                    type="email"
                    value={registerForm.email}
                    onChange={(event) => setRegisterForm({ ...registerForm, email: event.target.value })}
                    required
                  />
                </label>
                <label>
                  Mật khẩu
                  <input
                    autoComplete="new-password"
                    minLength={8}
                    type="password"
                    value={registerForm.password}
                    onChange={(event) => setRegisterForm({ ...registerForm, password: event.target.value })}
                    required
                  />
                </label>
                <button className="primary-button" disabled={busy} type="submit">
                  <QrCode size={18} aria-hidden="true" />
                  <span>Tạo QR</span>
                </button>
              </form>
            </section>

            <section className="panel qr-panel">
              <div className="panel-heading">
                <Smartphone size={20} aria-hidden="true" />
                <h2>Google Authenticator</h2>
              </div>
              {registration ? (
                <>
                  <img className="qr-image" src={registration.qrCodeDataUrl} alt="QR TOTP" />
                  <div className="secret-row">
                    <code>{registration.manualSecret}</code>
                    <button
                      className="icon-button"
                      type="button"
                      title="Sao chép secret"
                      onClick={() => copyText(registration.manualSecret, "secret")}
                    >
                      <Clipboard size={18} aria-hidden="true" />
                    </button>
                  </div>
                  <form className="inline-form" onSubmit={confirmRegistration}>
                    <label>
                      Mã 6 số
                      <input
                        inputMode="numeric"
                        maxLength={7}
                        placeholder="123 456"
                        value={confirmToken}
                        onChange={(event) => setConfirmToken(event.target.value)}
                        required
                      />
                    </label>
                    <button className="primary-button" disabled={busy} type="submit">
                      <CheckCircle2 size={18} aria-hidden="true" />
                      <span>Kích hoạt</span>
                    </button>
                  </form>
                </>
              ) : (
                <div className="empty-state">
                  <QrCode size={36} aria-hidden="true" />
                  <span>QR sẽ xuất hiện tại đây</span>
                </div>
              )}
            </section>

            {recoveryCodes.length > 0 && (
              <section className="panel recovery-panel">
                <div className="panel-heading">
                  <KeyRound size={20} aria-hidden="true" />
                  <h2>Mã khôi phục</h2>
                </div>
                <div className="code-grid">
                  {recoveryCodes.map((code) => (
                    <code key={code}>{code}</code>
                  ))}
                </div>
              </section>
            )}
          </div>
        )}

        {view === "login" && (
          <div className="content-grid login-grid">
            <section className="panel">
              <div className="panel-heading">
                <KeyRound size={20} aria-hidden="true" />
                <h2>Mật khẩu</h2>
              </div>
              <form className="stack" onSubmit={login}>
                <label>
                  Email
                  <input
                    autoComplete="email"
                    type="email"
                    value={loginForm.email}
                    onChange={(event) => setLoginForm({ ...loginForm, email: event.target.value })}
                    required
                  />
                </label>
                <label>
                  Mật khẩu
                  <input
                    autoComplete="current-password"
                    type="password"
                    value={loginForm.password}
                    onChange={(event) => setLoginForm({ ...loginForm, password: event.target.value })}
                    required
                  />
                </label>
                <button className="primary-button" disabled={busy} type="submit">
                  <ShieldCheck size={18} aria-hidden="true" />
                  <span>Tiếp tục</span>
                </button>
              </form>
            </section>

            <section className="panel">
              <div className="panel-heading">
                <Smartphone size={20} aria-hidden="true" />
                <h2>Mã TOTP</h2>
              </div>
              {challenge ? (
                <form className="stack" onSubmit={verifyLogin}>
                  <div className="challenge-box">
                    <span>{challenge.user.displayName}</span>
                    <strong>{challenge.user.email}</strong>
                    <small>Hết hạn {formatDate(challenge.expiresAt)}</small>
                  </div>
                  <label>
                    Mã 6 số
                    <input
                      autoFocus
                      inputMode="numeric"
                      maxLength={7}
                      placeholder="123 456"
                      value={loginToken}
                      onChange={(event) => setLoginToken(event.target.value)}
                      required
                    />
                  </label>
                  <button className="primary-button" disabled={busy} type="submit">
                    <CheckCircle2 size={18} aria-hidden="true" />
                    <span>Xác minh</span>
                  </button>
                </form>
              ) : session ? (
                <div className="session-box">
                  <CheckCircle2 size={36} aria-hidden="true" />
                  <strong>{session.user.displayName}</strong>
                  <code>{shortHash(session.accessToken)}</code>
                  <span>{session.audit ? shortHash(session.audit.eventHash) : "Session refreshed"}</span>
                </div>
              ) : (
                <div className="empty-state">
                  <Smartphone size={36} aria-hidden="true" />
                  <span>Challenge sẽ xuất hiện tại đây</span>
                </div>
              )}
            </section>
          </div>
        )}

        {view === "security" && (
          <section className="panel">
            <div className="panel-heading spaced">
              <span className="heading-inline">
                <ShieldCheck size={20} aria-hidden="true" />
                <h2>Security Overview</h2>
              </span>
              <button className="secondary-button" type="button" onClick={loadOverview} disabled={!session}>
                <RefreshCcw size={18} aria-hidden="true" />
                <span>Làm mới</span>
              </button>
            </div>
            {!session ? (
              <div className="empty-state compact-empty">
                <ShieldX size={32} aria-hidden="true" />
                <span>Đăng nhập để xem trạng thái bảo mật</span>
              </div>
            ) : overview ? (
              <div className="overview-grid">
                <div className="overview-card">
                  <span>Tài khoản</span>
                  <strong>{overview.user.email}</strong>
                  <small>{overview.user.mfaEnabled ? "MFA enabled" : "MFA pending"}</small>
                </div>
                <div className="overview-card">
                  <span>Phiên hoạt động</span>
                  <strong>{overview.activeSessions}</strong>
                  <small>Refresh token chưa revoke</small>
                </div>
                <div className="overview-card">
                  <span>Đăng nhập cuối</span>
                  <strong>{overview.user.lastLoginAt ? formatDate(overview.user.lastLoginAt) : "Chưa có"}</strong>
                  <small>{overview.user.roles.join(", ")}</small>
                </div>
                <div className="factor-list">
                  {overview.factors.map((factor) => (
                    <article className="audit-row" key={factor.id}>
                      <div className={factor.status === "active" ? "audit-icon success" : "audit-icon failure"}>
                        <Smartphone size={18} aria-hidden="true" />
                      </div>
                      <div className="audit-main">
                        <div>
                          <strong>{factor.type.toUpperCase()}</strong>
                          <span>{factor.status}</span>
                        </div>
                        <code>{shortHash(factor.id)}</code>
                      </div>
                      <div className="audit-chain">
                        <span>{factor.confirmedAt ? formatDate(factor.confirmedAt) : "Chưa kích hoạt"}</span>
                      </div>
                    </article>
                  ))}
                </div>
              </div>
            ) : (
              <div className="empty-state compact-empty">
                <ShieldCheck size={32} aria-hidden="true" />
                <span>Bấm làm mới để tải Security Overview</span>
              </div>
            )}
          </section>
        )}

        {view === "audits" && (
          <section className="panel audit-panel">
            <div className="panel-heading spaced">
              <span className="heading-inline">
                <Link2 size={20} aria-hidden="true" />
                <h2>Audit trail</h2>
              </span>
              <button className="secondary-button" type="button" onClick={refreshAudits}>
                <RefreshCcw size={18} aria-hidden="true" />
                <span>Làm mới</span>
              </button>
            </div>
            <div className="audit-list">
              {audits.length === 0 ? (
                <div className="empty-state compact-empty">
                  <Link2 size={32} aria-hidden="true" />
                  <span>Chưa có sự kiện</span>
                </div>
              ) : (
                audits.map((audit) => <AuditRow audit={audit} key={audit.id} />)
              )}
            </div>
          </section>
        )}
      </section>
    </main>
  );
}

function Metric({ label, value, tone }: { label: string; value: number; tone: "blue" | "green" | "amber" }) {
  return (
    <div className={`metric ${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}

function AuditRow({ audit }: { audit: Audit }) {
  const ok = audit.outcome === "success";

  return (
    <article className="audit-row">
      <div className={ok ? "audit-icon success" : "audit-icon failure"}>
        {ok ? <CheckCircle2 size={18} aria-hidden="true" /> : <ShieldX size={18} aria-hidden="true" />}
      </div>
      <div className="audit-main">
        <div>
          <strong>{ok ? "Success" : "Failure"}</strong>
          <span>{formatDate(audit.occurredAt)}</span>
        </div>
        <code>{shortHash(audit.eventHash)}</code>
      </div>
      <div className="audit-chain">
        <span className={`chain-pill ${audit.chainMode}`}>{audit.anchorStatus}</span>
        <code>{shortHash(audit.txHash)}</code>
        {audit.blockNumber && <span>Block {audit.blockNumber}</span>}
        {audit.reason && <span>{audit.reason}</span>}
      </div>
    </article>
  );
}

export default App;
