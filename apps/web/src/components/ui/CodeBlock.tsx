import React from "react";
import { cn } from "../../lib/cn";
import { CopyButton } from "./CopyButton";

export interface CodeBlockProps {
  value: string;
  label?: string;
  className?: string;
  breakAll?: boolean;
}

export function CodeBlock({
  value,
  label,
  className,
  breakAll = true,
}: CodeBlockProps) {
  return (
    <div
      className={cn(
        "group relative rounded-lg border border-border-default bg-surface-950/95 p-3 dark:bg-surface-950",
        className,
      )}
    >
      {label && (
        <div className="mb-1.5 flex items-center justify-between">
          <span className="text-micro font-semibold uppercase tracking-wider text-surface-400">
            {label}
          </span>
          <CopyButton value={value} />
        </div>
      )}
      <div className="flex items-start justify-between gap-2">
        <code
          className={cn(
            "block font-mono text-xs text-surface-300 leading-relaxed",
            breakAll ? "break-all" : "truncate",
          )}
        >
          {value}
        </code>
        {!label && (
          <CopyButton
            value={value}
            className="opacity-0 transition-opacity group-hover:opacity-100"
          />
        )}
      </div>
    </div>
  );
}
