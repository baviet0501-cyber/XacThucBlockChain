import React from "react";
import { cn } from "../../lib/cn";

type Variant = "default" | "elevated" | "outlined" | "glass";
type Padding = "none" | "sm" | "md" | "lg";

export interface CardProps {
  children: React.ReactNode;
  className?: string;
  variant?: Variant;
  padding?: Padding;
  hover?: boolean;
  onClick?: React.MouseEventHandler<HTMLDivElement>;
}

const variants: Record<Variant, string> = {
  default: "bg-surface-card border border-border-default shadow-sm dark:shadow-black/20",
  elevated:
    "bg-surface-card border border-border-default shadow-xl shadow-slate-950/10 dark:shadow-black/40",
  outlined: "bg-surface-card border-2 border-border-strong shadow-xs dark:border-white/15",
  glass: "glass border border-border-strong shadow-lg shadow-primary-950/10 dark:shadow-black/30",
};

const paddings: Record<Padding, string> = {
  none: "",
  sm: "p-4",
  md: "p-5",
  lg: "p-6",
};

export function Card({
  children,
  className,
  variant = "default",
  padding = "md",
  hover = false,
  onClick,
}: CardProps) {
  return (
    <div
      onClick={onClick}
      className={cn(
        "rounded-xl transition-all duration-200",
        variants[variant],
        paddings[padding],
        hover &&
          "hover:shadow-xl hover:border-primary-400/60 dark:hover:border-primary-400/40 cursor-pointer hover:-translate-y-1",
        className,
      )}
    >
      {children}
    </div>
  );
}

export function CardHeader({
  className,
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <div className={cn("flex items-center justify-between mb-4", className)}>
      {children}
    </div>
  );
}

export function CardTitle({
  className,
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <h3 className={cn("text-base font-semibold text-text tracking-tight", className)}>
      {children}
    </h3>
  );
}

export function CardDescription({
  className,
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <p className={cn("text-caption text-text-muted mt-0.5", className)}>
      {children}
    </p>
  );
}

export function CardContent({
  className,
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) {
  return <div className={cn("", className)}>{children}</div>;
}

export function CardDivider() {
  return <div className="my-4 border-t border-border-default" />;
}
