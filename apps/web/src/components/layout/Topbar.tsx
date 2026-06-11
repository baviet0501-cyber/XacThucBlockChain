interface TopbarProps {
  eyebrow: string;
  title: string;
  stats: { total: number; success: number; anchored: number };
}

function Metric({ label, value, tone }: { label: string; value: number; tone: "blue" | "green" | "amber" }) {
  const colors = { blue: "text-primary", green: "text-success", amber: "text-warning" };
  return (
    <div className="grid gap-1 min-h-[72px] p-3 border border-border rounded-lg bg-surface">
      <span className="text-xs text-text-muted">{label}</span>
      <strong className={`text-2xl leading-none ${colors[tone]}`}>{value}</strong>
    </div>
  );
}

export function Topbar({ eyebrow, title, stats }: TopbarProps) {
  return (
    <header className="flex items-start justify-between gap-5 mb-5">
      <div>
        <p className="text-xs font-bold uppercase text-text-muted mb-1.5">{eyebrow}</p>
        <h1 className="text-3xl font-bold text-text leading-tight">{title}</h1>
      </div>
      <div className="grid grid-cols-3 gap-2.5 min-w-[320px]">
        <Metric label="Audit" value={stats.total} tone="blue" />
        <Metric label="Thành công" value={stats.success} tone="green" />
        <Metric label="On-chain" value={stats.anchored} tone="amber" />
      </div>
    </header>
  );
}
