import React from "react";
import { ArrowUpRight, ArrowDownRight } from "lucide-react";
import { Card } from "./Card";
import { Skeleton } from "./Skeleton";
import { cn } from "../../lib/cn";

type Tone = "primary" | "green" | "yellow" | "purple" | "red";

export interface StatCardProps {
  label: string;
  value: React.ReactNode;
  icon: React.ComponentType<{ className?: string }>;
  tone?: Tone;
  trend?: { value: string; direction: "up" | "down" };
  loading?: boolean;
  className?: string;
}

const iconBgs: Record<Tone, string> = {
  primary:
    "bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400",
  green:
    "bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400",
  yellow:
    "bg-accent-yellow-50 text-accent-yellow-600 dark:bg-accent-yellow-500/10 dark:text-accent-yellow-400",
  purple:
    "bg-accent-purple-50 text-accent-purple-600 dark:bg-accent-purple-500/10 dark:text-accent-purple-400",
  red:
    "bg-accent-red-50 text-accent-red-600 dark:bg-accent-red-500/10 dark:text-accent-red-400",
};

export function StatCard({
  label,
  value,
  icon: Icon,
  tone = "primary",
  trend,
  loading = false,
  className,
}: StatCardProps) {
  return (
    <Card className={cn("relative overflow-hidden", className)}>
      {/* Subtle gradient glow in corner */}
      <div
        className={cn(
          "absolute -right-4 -top-4 h-20 w-20 rounded-full opacity-40 blur-2xl",
          tone === "primary" && "bg-primary-400",
          tone === "green" && "bg-accent-green-400",
          tone === "yellow" && "bg-accent-yellow-400",
          tone === "purple" && "bg-accent-purple-400",
          tone === "red" && "bg-accent-red-400",
        )}
      />
      <div className="relative flex items-start justify-between">
        <div className="space-y-2">
          <p className="text-caption font-medium text-text-muted">{label}</p>
          {loading ? (
            <Skeleton className="h-8 w-20 rounded-md" />
          ) : (
            <p className="text-3xl font-bold tracking-tight text-text">{value}</p>
          )}
          {trend && (
            <div
              className={cn(
                "inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-micro font-semibold",
                trend.direction === "up"
                  ? "bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400"
                  : "bg-accent-red-50 text-accent-red-600 dark:bg-accent-red-500/10 dark:text-accent-red-400",
              )}
            >
              {trend.direction === "up" ? (
                <ArrowUpRight className="h-3 w-3" />
              ) : (
                <ArrowDownRight className="h-3 w-3" />
              )}
              {trend.value}
            </div>
          )}
        </div>
        <div
          className={cn(
            "flex h-10 w-10 shrink-0 items-center justify-center rounded-xl",
            iconBgs[tone],
          )}
        >
          <Icon className="h-5 w-5" />
        </div>
      </div>
    </Card>
  );
}
