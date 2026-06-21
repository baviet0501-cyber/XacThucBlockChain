import { useTheme } from "../../hooks/useTheme";

/**
 * Applies the persisted theme to <html> on mount (no flash of wrong theme).
 * Renders nothing.
 */
export function ThemeInitializer() {
  useTheme();
  return null;
}
