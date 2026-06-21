import React from "react";
import { cn } from "../../lib/cn";

type Variant =
  | "success"
  | "warning"
  | "danger"
  | "info"
  | "neutral"
  | "purple"
  | "gradient";
type Size = "sm" | "md";

export interface BadgeProps {
  variant?: Variant;
  size?: Size;
  dot?: boolean;
  children: React.ReactNode;
  className?: string;
}

const variants: Record<Variant, string> = {
  success:
    "border-accent-green-200 bg-accent-green-50 text-accent-green-700 dark:border-accent-green-500/20 dark:bg-accent-green-500/10 dark:text-accent-green-400",
  warning:
    "border-accent-yellow-200 bg-accent-yellow-50 text-accent-yellow-700 dark:border-accent-yellow-500/20 dark:bg-accent-yellow-500/10 dark:text-accent-yellow-400",
  danger:
    "border-accent-red-200 bg-accent-red-50 text-accent-red-700 dark:border-accent-red-500/20 dark:bg-accent-red-500/10 dark:text-accent-red-400",
  info:
    "border-primary-200 bg-primary-50 text-primary-700 dark:border-primary-500/20 dark:bg-primary-500/10 dark:text-primary-400",
  neutral:
    "border-border-default bg-surface-card-hover text-text-muted dark:border-border-strong",
  purple:
    "border-accent-purple-200 bg-accent-purple-50 text-accent-purple-700 dark:border-accent-purple-500/20 dark:bg-accent-purple-500/10 dark:text-accent-purple-400",
  gradient:
    "border-primary-200 bg-gradient-to-r from-primary-50 to-accent-purple-50 text-primary-700 dark:border-primary-500/20 dark:from-primary-500/10 dark:to-accent-purple-500/10 dark:text-primary-400",
};

const dotColors: Record<Variant, string> = {
  success: "bg-accent-green-500",
  warning: "bg-accent-yellow-500",
  danger: "bg-accent-red-500",
  info: "bg-primary-500",
  neutral: "bg-surface-400",
  purple: "bg-accent-purple-500",
  gradient: "bg-primary-500",
};

const sizes: Record<Size, string> = {
  sm: "px-1.5 py-0.5 text-[10px]",
  md: "px-2 py-0.5 text-xs",
};

export function Badge({
  variant = "neutral",
  size = "md",
  dot = false,
  children,
  className,
}: BadgeProps) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full border font-medium leading-none whitespace-nowrap",
        variants[variant],
        sizes[size],
        className,
      )}
    >
      {dot && (
        <span
          className={cn("h-1.5 w-1.5 rounded-full shrink-0", dotColors[variant])}
        />
      )}
      {children}
    </span>
  );
}
