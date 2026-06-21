import React, { useEffect, useRef, useState } from "react";
import { cn } from "../../lib/cn";

interface DropdownProps {
  trigger: React.ReactNode;
  children: React.ReactNode;
  align?: "left" | "right";
  className?: string;
  contentClassName?: string;
}

export function Dropdown({
  trigger,
  children,
  align = "right",
  className,
  contentClassName,
}: DropdownProps) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    function handleClick(e: MouseEvent) {
      if (ref.current && !ref.current.contains(e.target as Node)) {
        setOpen(false);
      }
    }
    function handleKey(e: KeyboardEvent) {
      if (e.key === "Escape") setOpen(false);
    }
    if (open) {
      document.addEventListener("mousedown", handleClick);
      document.addEventListener("keydown", handleKey);
    }
    return () => {
      document.removeEventListener("mousedown", handleClick);
      document.removeEventListener("keydown", handleKey);
    };
  }, [open]);

  return (
    <div ref={ref} className={cn("relative", className)}>
      <div onClick={() => setOpen((o) => !o)}>{trigger}</div>
      {open && (
        <div
          className={cn(
            "absolute z-50 mt-2 min-w-[180px] animate-scale-in rounded-xl border border-border-default shadow-lg",
            "bg-surface-elevated p-1.5",
            align === "right" ? "right-0" : "left-0",
            contentClassName,
          )}
          onClick={() => setOpen(false)}
        >
          {children}
        </div>
      )}
    </div>
  );
}

export function DropdownItem({
  icon,
  children,
  onClick,
  className,
  danger,
}: {
  icon?: React.ComponentType<{ className?: string }>;
  children: React.ReactNode;
  onClick?: () => void;
  className?: string;
  danger?: boolean;
}) {
  const Icon = icon;
  return (
    <button
      onClick={onClick}
      className={cn(
        "flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm text-left transition-colors",
        danger
          ? "text-accent-red-600 hover:bg-accent-red-50 dark:text-accent-red-400 dark:hover:bg-accent-red-500/10"
          : "text-text hover:bg-surface-card-hover",
        className,
      )}
    >
      {Icon && <Icon className="h-4 w-4 shrink-0" />}
      {children}
    </button>
  );
}

export function DropdownLabel({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <div className="px-2.5 py-1.5 text-micro font-medium text-text-subtle">
      {children}
    </div>
  );
}

export function DropdownSeparator() {
  return <div className="my-1.5 border-t border-border-default" />;
}
