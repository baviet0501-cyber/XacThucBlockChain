import { Languages } from "lucide-react";
import { useI18n } from "../../hooks/useI18n";
import { cn } from "../../lib/cn";

/**
 * Compact pill that toggles between EN / VI. Mirrors the ThemeToggle's sizing
 * so the two sit naturally side by side in the Topbar and on auth screens.
 */
export function LocaleToggle({ className }: { className?: string }) {
  const { locale, toggleLocale } = useI18n();
  const next = locale === "vi" ? "EN" : "VI";

  return (
    <button
      onClick={toggleLocale}
      className={cn(
        "flex h-8 items-center gap-1.5 rounded-lg px-2 text-micro font-bold tracking-wide text-text-subtle transition-colors hover:bg-surface-card-hover hover:text-text",
        className,
      )}
      title={locale === "vi" ? "Switch to English" : "Chuyển sang Tiếng Việt"}
      aria-label={locale === "vi" ? "Switch to English" : "Chuyển sang Tiếng Việt"}
    >
      <Languages className="h-[15px] w-[15px]" />
      <span className="w-5 text-center">{next}</span>
    </button>
  );
}
