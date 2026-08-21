import React from "react";
import { Loader2 } from "lucide-react";
import { cn } from "../../lib/cn";

type Variant = "primary" | "secondary" | "outline" | "ghost" | "danger" | "subtle";
type Size = "sm" | "md" | "lg" | "icon";

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
  loading?: boolean;
}

const base =
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-lg font-medium transition-all duration-200 " +
  "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 " +
  "focus-visible:ring-offset-bg disabled:opacity-40 disabled:pointer-events-none " +
  "active:scale-[0.97] select-none cursor-pointer";

const variants: Record<Variant, string> = {
  primary:
    "bg-gradient-to-r from-primary-500 via-indigo-500 to-accent-purple-600 text-white shadow-md shadow-primary-500/20 " +
    "hover:from-primary-600 hover:via-indigo-600 hover:to-accent-purple-700 hover:shadow-lg hover:shadow-primary-500/30",
  secondary:
    "bg-surface-card text-text border border-border-default shadow-xs " +
    "hover:bg-surface-card-hover hover:border-primary-400/50 dark:hover:border-primary-400/40",
  outline:
    "bg-transparent text-text border border-border-strong " +
    "hover:bg-primary-500/10 hover:border-primary-400/60 dark:hover:bg-primary-400/10",
  ghost: "text-text-muted hover:bg-surface-card-hover hover:text-text",
  danger:
    "bg-gradient-to-b from-accent-red-500 to-accent-red-600 text-white shadow-sm shadow-accent-red-500/20 " +
    "hover:from-accent-red-600 hover:to-accent-red-700 hover:shadow-md",
  subtle:
    "bg-primary-50 text-primary-700 hover:bg-primary-100 dark:bg-primary-500/10 dark:text-primary-300 dark:hover:bg-primary-500/20",
};

const sizes: Record<Size, string> = {
  sm: "h-8 px-3 text-xs gap-1.5",
  md: "h-10 px-4 text-sm gap-2",
  lg: "h-11 px-6 text-sm gap-2",
  icon: "h-10 w-10 p-0",
};

export function Button({
  variant = "primary",
  size = "md",
  loading = false,
  disabled,
  className,
  children,
  ...props
}: ButtonProps) {
  return (
    <button
      className={cn(base, variants[variant], sizes[size], className)}
      disabled={disabled || loading}
      {...props}
    >
      {loading && <Loader2 className="h-4 w-4 animate-spin" />}
      {children}
    </button>
  );
}
