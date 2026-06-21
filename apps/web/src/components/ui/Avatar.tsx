import React from "react";
import { cn } from "../../lib/cn";

type Size = "sm" | "md" | "lg";

export interface AvatarProps {
  name?: string;
  src?: string;
  size?: Size;
  online?: boolean;
  className?: string;
}

const sizeMap: Record<Size, string> = {
  sm: "h-8 w-8 text-xs",
  md: "h-9 w-9 text-sm",
  lg: "h-10 w-10 text-sm",
};

const dotPositions: Record<Size, string> = {
  sm: "h-2 w-2 border border-surface-card -bottom-0.5 -right-0.5",
  md: "h-2.5 w-2.5 border-2 border-surface-card -bottom-0.5 -right-0.5",
  lg: "h-3 w-3 border-2 border-surface-card -bottom-0.5 -right-0.5",
};

function getInitials(name?: string): string {
  if (!name) return "?";
  return name
    .split(/\s+/)
    .filter(Boolean)
    .map((w) => w[0])
    .slice(0, 2)
    .join("")
    .toUpperCase();
}

export function Avatar({
  name,
  src,
  size = "md",
  online = false,
  className,
}: AvatarProps) {
  return (
    <div className={cn("relative shrink-0", className)}>
      <div
        className={cn(
          "flex items-center justify-center rounded-full font-semibold overflow-hidden",
          "bg-gradient-to-br from-primary-500 to-accent-purple-500 text-white",
          sizeMap[size],
        )}
      >
        {src ? (
          <img
            src={src}
            alt={name || "avatar"}
            className="h-full w-full object-cover"
          />
        ) : (
          getInitials(name)
        )}
      </div>
      {online && (
        <span
          className={cn(
            "absolute rounded-full bg-accent-green-500",
            dotPositions[size],
          )}
        />
      )}
    </div>
  );
}
