import { clsx, type ClassValue } from "clsx";

/**
 * Merge class names conditionally.
 * Usage: cn("px-4", isActive && "bg-primary-600", className)
 */
export function cn(...inputs: ClassValue[]): string {
  return clsx(inputs);
}
