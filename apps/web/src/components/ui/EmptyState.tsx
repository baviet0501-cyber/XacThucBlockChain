import { type ReactNode } from "react";

interface EmptyStateProps {
  icon?: ReactNode;
  title: string;
  description?: string;
  action?: ReactNode;
  compact?: boolean;
}

export function EmptyState({ icon, title, description, action, compact = false }: EmptyStateProps) {
  return (
    <div className={`grid place-items-center gap-3 border border-dashed border-border rounded-xl text-text-muted text-center ${compact ? "min-h-40 p-5" : "min-h-56 p-6"}`}>
      {icon && <span className="w-9 h-9 opacity-50">{icon}</span>}
      <div>
        <p className="font-medium">{title}</p>
        {description && <p className="text-sm mt-1">{description}</p>}
      </div>
      {action}
    </div>
  );
}
