import React from "react";
import { CheckCircle2, ShieldAlert } from "lucide-react";
import type { FactorInfo } from "@blockchain-mfa/shared";
import type { EnrollmentFactorView } from "../../hooks/useEnrollmentFactor";
import { Button } from "../ui/Button";
import { Card } from "../ui/Card";
import { Skeleton, SkeletonText } from "../ui/Skeleton";

type EnrollmentFactorGateProps = {
  protocol: "ZKPass" | "zkAuth";
  view: EnrollmentFactorView;
  onReload(): void;
  onRestart(): void;
  onManage(): void;
  children: React.ReactNode;
};

function factorPresentation(
  protocol: EnrollmentFactorGateProps["protocol"],
  status: FactorInfo["status"]
) {
  switch (status) {
    case "active":
      return {
        title: `${protocol} is active`,
        description: "This authentication factor is already active for your account.",
        tone: "success" as const,
      };
    case "pending":
      return {
        title: `${protocol} confirmation is pending`,
        description: "Confirmation was not completed. Restart enrollment to create fresh client artifacts.",
        action: "restart" as const,
      };
    case "pending_chain_confirm":
      return {
        title: `${protocol} is waiting for blockchain confirmation`,
        description: "Do not submit a duplicate enrollment while the previous transaction is pending.",
        action: "reload" as const,
      };
    case "pending_revoke":
      return {
        title: `${protocol} revocation is in progress`,
        description: "Manage the existing factor before attempting another enrollment.",
        action: "manage" as const,
      };
    case "chain_failed":
      return {
        title: `${protocol} blockchain enrollment failed`,
        description: "The previous blockchain transaction did not activate this factor.",
        action: "restart" as const,
      };
    case "upgrade_required":
      return {
        title: `${protocol} requires a security upgrade`,
        description: "Revoke the legacy factor in Security before enrolling its encrypted replacement.",
        action: "manage" as const,
      };
    case "revoked":
      return {
        title: `${protocol} enrollment is unavailable`,
        description: "This revoked factor is no longer available for enrollment actions.",
      };
    default:
      return {
        title: `${protocol} enrollment is unavailable`,
        description: `Current factor status: ${status}`,
      };
  }
}

export function EnrollmentFactorGate({
  protocol,
  view,
  onReload,
  onRestart,
  onManage,
  children,
}: EnrollmentFactorGateProps) {
  const [pendingFocus, setPendingFocus] = React.useState<"reload" | "restart" | null>(null);
  const errorHeadingRef = React.useRef<HTMLHeadingElement>(null);
  const factorHeadingRef = React.useRef<HTMLHeadingElement>(null);
  const enrollmentRef = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    if (!pendingFocus) return;

    let focusTarget: HTMLElement | null = null;
    if (view.kind === "factor" && pendingFocus === "reload") {
      focusTarget = factorHeadingRef.current;
    } else if (view.kind === "load_error" && pendingFocus === "reload") {
      focusTarget = errorHeadingRef.current;
    } else if (view.kind === "enrollment") {
      focusTarget = enrollmentRef.current?.querySelector<HTMLElement>(
        "button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [href], [tabindex]:not([tabindex='-1'])"
      ) ?? null;
    }

    if (!focusTarget) return;
    focusTarget.focus();
    setPendingFocus(null);
  }, [pendingFocus, view]);

  const reload = () => {
    setPendingFocus("reload");
    onReload();
  };

  const restart = () => {
    setPendingFocus("restart");
    onRestart();
  };

  if (view.kind === "loading") {
    return <Card padding="lg">
      <div className="space-y-4" role="status" aria-live="polite" aria-busy="true">
        <span className="sr-only">Loading {protocol} status</span>
        <Skeleton className="mx-auto h-10 w-10 rounded-full" />
        <SkeletonText lines={3} />
      </div>
    </Card>;
  }

  if (view.kind === "load_error") {
    return <Card padding="lg">
      <div className="space-y-4 text-center">
        <ShieldAlert className="mx-auto h-10 w-10 text-danger-600" />
        <h2 ref={errorHeadingRef} tabIndex={-1} className="text-subtitle text-text">
          Unable to load {protocol} status
        </h2>
        <p role="alert" className="text-sm text-danger-600">{view.message}</p>
        <Button className="w-full" onClick={reload}>Try again</Button>
      </div>
    </Card>;
  }

  if (view.kind === "enrollment") {
    return <div ref={enrollmentRef} className="contents">{children}</div>;
  }

  const presentation = factorPresentation(protocol, view.factor.status);

  return <Card padding="lg">
    <div className="space-y-4 text-center" role="status" aria-live="polite">
      {presentation.tone === "success" && (
        <CheckCircle2 className="mx-auto h-10 w-10 text-accent-green-500" />
      )}
      <h2 ref={factorHeadingRef} tabIndex={-1} className="text-subtitle text-text">
        {presentation.title}
      </h2>
      <p className="text-sm text-text-muted">{presentation.description}</p>
      {presentation.action === "restart" && (
        <Button className="w-full" onClick={restart}>Restart enrollment</Button>
      )}
      {presentation.action === "reload" && (
        <Button className="w-full" onClick={reload}>Reload status</Button>
      )}
      {presentation.action === "manage" && (
        <Button className="w-full" onClick={onManage}>Manage in Security</Button>
      )}
    </div>
  </Card>;
}
