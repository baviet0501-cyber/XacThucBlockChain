import { Link2, CheckCircle2, ShieldX, RefreshCcw } from "lucide-react";
import { Card, CardHeader, Button, Badge, EmptyState } from "../components/ui";
import type { Audit } from "../types";

const shortHash = (v: string) => `${v.slice(0, 10)}...${v.slice(-8)}`;
const formatDate = (v: string) => new Intl.DateTimeFormat("vi-VN", { dateStyle: "short", timeStyle: "medium" }).format(new Date(v));

interface AuditsPageProps {
  audits: Audit[];
  onRefresh: () => void;
}

function AuditRow({ audit }: { audit: Audit }) {
  const ok = audit.outcome === "success";

  return (
    <article className="flex items-center gap-3 p-3 border border-border rounded-xl">
      <span className={ok ? "text-success" : "text-danger"}>
        {ok ? <CheckCircle2 size={18} /> : <ShieldX size={18} />}
      </span>
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2">
          <strong>{ok ? "Success" : "Failure"}</strong>
          <span className="text-sm text-text-muted">{formatDate(audit.occurredAt)}</span>
        </div>
        <code className="font-mono text-xs">{shortHash(audit.eventHash)}</code>
      </div>
      <div className="flex items-center gap-2 text-sm">
        <Badge variant={audit.chainMode === "evm" ? "success" : audit.chainMode === "failed" ? "danger" : "neutral"}>
          {audit.anchorStatus}
        </Badge>
        <code className="font-mono text-xs">{shortHash(audit.txHash)}</code>
        {audit.blockNumber && <span>Block {audit.blockNumber}</span>}
        {audit.reason && <span className="text-text-muted">{audit.reason}</span>}
      </div>
    </article>
  );
}

export function AuditsPage({ audits, onRefresh }: AuditsPageProps) {
  return (
    <Card>
      <CardHeader
        icon={<Link2 size={20} />}
        title="Audit trail"
        action={
          <Button variant="secondary" size="sm" icon={<RefreshCcw size={18} />} onClick={onRefresh}>
            Làm mới
          </Button>
        }
      />
      <div className="grid gap-2">
        {audits.length === 0 ? (
          <EmptyState icon={<Link2 size={32} />} title="Chưa có sự kiện" compact />
        ) : (
          audits.map(audit => <AuditRow audit={audit} key={audit.id} />)
        )}
      </div>
    </Card>
  );
}
