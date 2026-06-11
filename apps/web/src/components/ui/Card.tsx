import { type ReactNode } from "react";

interface CardProps {
  children: ReactNode;
  className?: string;
}

interface CardHeaderProps {
  icon?: ReactNode;
  title: string;
  action?: ReactNode;
  className?: string;
}

export function Card({ children, className = "" }: CardProps) {
  return (
    <div className={`min-w-0 p-5 border border-border rounded-xl bg-surface shadow-sm ${className}`}>
      {children}
    </div>
  );
}

export function CardHeader({ icon, title, action, className = "" }: CardHeaderProps) {
  return (
    <div className={`flex items-center justify-between gap-3 min-h-8 mb-4 ${className}`}>
      <div className="flex items-center gap-2.5 text-text">
        {icon && <span className="w-5 h-5">{icon}</span>}
        <h2 className="text-base font-semibold leading-tight">{title}</h2>
      </div>
      {action}
    </div>
  );
}
