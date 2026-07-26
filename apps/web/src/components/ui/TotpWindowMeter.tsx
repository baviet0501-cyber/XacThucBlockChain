import { cn } from "../../lib/cn";
import { useI18n } from "../../hooks/useI18n";
import { useTotpWindow } from "../../hooks/useTotpWindow";

/**
 * Below this many seconds left, starting a sign-in is likely to outlive the code:
 * two MetaMask prompts and in-browser proving sit between typing it and the API
 * checking it. The API tolerates a couple of steps of drift, so a rollover is
 * survivable rather than fatal — hence a suggestion to wait, not a block.
 */
const LOW_SECONDS = 8;
const WINDOW_SECONDS = 30;

export function TotpWindowMeter({ active = true, className }: { active?: boolean; className?: string }) {
  const { t } = useI18n();
  const { secondsLeft } = useTotpWindow(active);
  const low = secondsLeft <= LOW_SECONDS;

  return (
    <div className={cn("space-y-1.5", className)}>
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-caption text-text-subtle">{t("zkauth.window.label")}</span>
        <span
          className={cn("text-caption font-medium tabular-nums", low ? "text-accent-yellow-600" : "text-text-muted")}
          // Seconds tick four times a second; announcing each one would be noise.
          aria-live="off"
        >
          {t("zkauth.window.remaining", { seconds: secondsLeft })}
        </span>
      </div>
      <div className="h-1 overflow-hidden rounded-full bg-surface-card-active">
        <div
          className={cn(
            "h-full rounded-full transition-[width] duration-200 ease-linear",
            low ? "bg-accent-yellow-500" : "bg-primary-500"
          )}
          style={{ width: `${(secondsLeft / WINDOW_SECONDS) * 100}%` }}
        />
      </div>
      {low && <p className="text-caption text-accent-yellow-600">{t("zkauth.window.low")}</p>}
    </div>
  );
}
