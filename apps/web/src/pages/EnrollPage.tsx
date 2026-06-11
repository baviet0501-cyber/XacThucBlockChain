import { FormEvent, useState } from "react";
import { QrCode, UserPlus, Smartphone, CheckCircle2, Clipboard, KeyRound } from "lucide-react";
import { Card, CardHeader, Button, Input } from "../components/ui";
import { apiRequest, ApiError } from "../api";
import type { RegisterResponse, ConfirmResponse } from "../types";

interface EnrollPageProps {
  apiBase: string;
  onSuccess: () => void;
}

export function EnrollPage({ apiBase, onSuccess }: EnrollPageProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState({ displayName: "", email: "", password: "" });
  const [registration, setRegistration] = useState<RegisterResponse | null>(null);
  const [confirmToken, setConfirmToken] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([]);

  const register = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const payload = await apiRequest<RegisterResponse>(apiBase, "/v1/auth/register", {
        method: "POST",
        body: JSON.stringify(form)
      });
      setRegistration(payload);
      setRecoveryCodes([]);
      setConfirmToken("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Đăng ký thất bại");
    } finally {
      setBusy(false);
    }
  };

  const confirm = async (e: FormEvent) => {
    e.preventDefault();
    if (!registration) return;
    setBusy(true);
    setError(null);
    try {
      const payload = await apiRequest<ConfirmResponse>(apiBase, "/v1/auth/mfa/enroll/confirm", {
        method: "POST",
        body: JSON.stringify({ userId: registration.user.id, factorId: registration.factorId, token: confirmToken })
      });
      setRegistration(prev => prev ? { ...prev, user: payload.user } : prev);
      setRecoveryCodes(payload.recoveryCodes);
      onSuccess();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Xác nhận thất bại");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid grid-cols-[minmax(280px,430px)_minmax(320px,1fr)] gap-4 items-start max-lg:grid-cols-1">
      <Card>
        <CardHeader icon={<UserPlus size={20} />} title="Tài khoản" />
        <form className="grid gap-3.5" onSubmit={register}>
          <Input label="Họ tên" autoComplete="name" value={form.displayName} onChange={e => setForm({ ...form, displayName: e.target.value })} required />
          <Input label="Email" type="email" autoComplete="email" value={form.email} onChange={e => setForm({ ...form, email: e.target.value })} required />
          <Input label="Mật khẩu" type="password" autoComplete="new-password" minLength={8} value={form.password} onChange={e => setForm({ ...form, password: e.target.value })} required />
          {error && <p className="text-sm text-danger">{error}</p>}
          <Button type="submit" loading={busy} icon={<QrCode size={18} />}>Tạo QR</Button>
        </form>
      </Card>

      <Card>
        <CardHeader icon={<Smartphone size={20} />} title="Google Authenticator" />
        {registration ? (
          <div className="grid gap-3.5">
            <img className="w-56 h-56 border border-border rounded-lg" src={registration.qrCodeDataUrl} alt="QR TOTP" />
            <div className="grid grid-cols-[1fr_42px] gap-2 w-full max-w-[520px]">
              <code className="flex items-center min-h-[34px] px-2.5 bg-gray-50 border border-border rounded-md font-mono text-xs break-all">{registration.manualSecret}</code>
              <button onClick={() => navigator.clipboard.writeText(registration.manualSecret)} className="w-10 h-10 grid place-items-center bg-gray-100 rounded-lg hover:bg-gray-200">
                <Clipboard size={18} />
              </button>
            </div>
            <form className="grid gap-3.5" onSubmit={confirm}>
              <Input label="Mã 6 số" inputMode="numeric" maxLength={7} placeholder="123 456" value={confirmToken} onChange={e => setConfirmToken(e.target.value)} required />
              <Button type="submit" loading={busy} icon={<CheckCircle2 size={18} />}>Kích hoạt</Button>
            </form>
          </div>
        ) : (
          <div className="grid place-items-center gap-3 min-h-56 border border-dashed border-border rounded-xl text-text-muted">
            <QrCode size={36} className="opacity-50" />
            <span>QR sẽ xuất hiện tại đây</span>
          </div>
        )}
      </Card>

      {recoveryCodes.length > 0 && (
        <Card className="col-span-full">
          <CardHeader icon={<KeyRound size={20} />} title="Mã khôi phục" />
          <div className="grid grid-cols-[repeat(auto-fit,minmax(150px,1fr))] gap-2.5">
            {recoveryCodes.map(code => (
              <code key={code} className="flex items-center min-h-[34px] px-2 py-1.5 bg-gray-50 border border-border rounded-md font-mono text-xs">{code}</code>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
