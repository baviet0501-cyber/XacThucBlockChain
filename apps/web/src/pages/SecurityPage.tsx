import { ShieldCheck, ShieldX, Smartphone, RefreshCcw } from "lucide-react";
import { Card, CardHeader, Button, Badge, EmptyState } from "../components/ui";
import type { OverviewResponse, SessionState } from "../types";

const shortHash = (v: string) => `${v.slice(0, 10)}...${v.slice(-8)}`;
const formatDate = (v: string) => new Intl.DateTimeFormat("vi-VN", { dateStyle: "short", timeStyle: "medium" }).format(new Date(v));

interface SecurityPageProps {
  session: SessionState | null;
  overview: OverviewResponse | null;
  onRefresh: () => void;
}

export function SecurityPage({ session, overview, onRefresh }: SecurityPageProps) {
  return (
    <Card>
      <CardHeader
        icon={<ShieldCheck size={20} />}
        title="Security Overview"
        action={
          <Button variant="secondary" size="sm" disabled={!session} icon={<RefreshCcw size={18} />} onClick={onRefresh}>
            Làm mới
          </Button>
        }
      />
      {!session ? (
        <EmptyState icon={<ShieldX size={32} />} title="Đăng nhập để xem trạng thái bảo mật" compact />
      ) : overview ? (
        <div className="grid gap-4">
          <div className="grid grid-cols-3 gap-3 max-sm:grid-cols-1">
            <div className="grid gap-1 p-4 border border-border rounded-xl">
              <span className="text-sm text-text-muted">Tài khoản</span>
              <strong>{overview.user.email}</strong>
              <small className="text-sm">{overview.user.mfaEnabled ? "MFA enabled" : "MFA pending"}</small>
            </div>
            <div className="grid gap-1 p-4 border border-border rounded-xl">
              <span className="text-sm text-text-muted">Phiên hoạt động</span>
              <strong>{overview.activeSessions}</strong>
              <small className="text-sm">Refresh token chưa revoke</small>
            </div>
            <div className="grid gap-1 p-4 border border-border rounded-xl">
              <span className="text-sm text-text-muted">Đăng nhập cuối</span>
              <strong>{overview.user.lastLoginAt ? formatDate(overview.user.lastLoginAt) : "Chưa có"}</strong>
              <small className="text-sm">{overview.user.roles.join(", ")}</small>
            </div>
          </div>
          <div className="grid gap-2">
            {overview.factors.map(factor => (
              <article className="flex items-center gap-3 p-3 border border-border rounded-xl" key={factor.id}>
                <span className={factor.status === "active" ? "text-success" : "text-danger"}>
                  <Smartphone size={18} />
                </span>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <strong>{factor.type.toUpperCase()}</strong>
                    <Badge variant={factor.status === "active" ? "success" : "danger"}>{factor.status}</Badge>
                  </div>
                  <code className="font-mono text-xs">{shortHash(factor.id)}</code>
                </div>
                <span className="text-sm text-text-muted">
                  {factor.confirmedAt ? formatDate(factor.confirmedAt) : "Chưa kích hoạt"}
                </span>
              </article>
            ))}
          </div>
        </div>
      ) : (
        <EmptyState icon={<ShieldCheck size={32} />} title="Bấm làm mới để tải Security Overview" compact />
      )}
    </Card>
  );
}
