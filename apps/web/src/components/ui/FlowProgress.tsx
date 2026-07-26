import { Check, Circle, Loader2, X } from "lucide-react";
import { cn } from "../../lib/cn";

/**
 * A ZK sign-in runs several steps that each block for a visibly long time, and
 * two of them hand control to MetaMask. Under a single spinner the user cannot
 * tell a wallet popup waiting behind the window from a proof being computed, so
 * each step is named, and the running one may explain what to do next.
 *
 * The container is a polite live region: stage changes are announced rather than
 * only drawn, because the step that most needs explaining (a MetaMask prompt) is
 * exactly the one that steals focus.
 */

export interface FlowStep {
  id: string;
  label: string;
  /** Shown only while this step is the running one. */
  hint?: string;
}

export interface FlowProgressProps {
  steps: FlowStep[];
  /** Step currently running, or null when the flow has not started. */
  activeId: string | null;
  /** Marks the active step as failed instead of running. */
  failed?: boolean;
  className?: string;
}

export function FlowProgress({ steps, activeId, failed = false, className }: FlowProgressProps) {
  const activeIndex = steps.findIndex((step) => step.id === activeId);
  if (activeIndex < 0) return null;

  return (
    <ol
      // aria-live without role="status": the announcement behaviour is what
      // matters here, and claiming the status role would collide with the one
      // status region a page is expected to have.
      aria-live="polite"
      className={cn(
        "space-y-2.5 rounded-xl border border-border-default bg-surface-card-hover p-4",
        className
      )}
    >
      {steps.map((step, index) => {
        const state =
          index < activeIndex ? "done" : index > activeIndex ? "pending" : failed ? "failed" : "active";
        return (
          <li key={step.id} className="flex gap-2.5">
            <StepIcon state={state} />
            <div className="min-w-0 flex-1">
              <p
                className={cn(
                  "text-sm leading-5",
                  state === "pending" && "text-text-subtle",
                  state === "done" && "text-text-muted",
                  state === "active" && "font-medium text-text",
                  state === "failed" && "font-medium text-danger-600"
                )}
              >
                {step.label}
              </p>
              {state === "active" && step.hint && (
                <p className="mt-0.5 text-caption text-text-muted">{step.hint}</p>
              )}
            </div>
          </li>
        );
      })}
    </ol>
  );
}

function StepIcon({ state }: { state: "done" | "active" | "pending" | "failed" }) {
  const shell = "mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full";
  if (state === "done") {
    return (
      <span className={cn(shell, "bg-accent-green-500 text-white")} aria-hidden="true">
        <Check className="h-2.5 w-2.5" strokeWidth={3} />
      </span>
    );
  }
  if (state === "failed") {
    return (
      <span className={cn(shell, "bg-danger-500 text-white")} aria-hidden="true">
        <X className="h-2.5 w-2.5" strokeWidth={3} />
      </span>
    );
  }
  if (state === "active") {
    return <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin text-primary-500" aria-hidden="true" />;
  }
  return <Circle className="mt-0.5 h-4 w-4 shrink-0 text-border-strong" aria-hidden="true" />;
}
