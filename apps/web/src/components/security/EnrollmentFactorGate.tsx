import React from "react";
import { CheckCircle2, ShieldAlert } from "lucide-react";
import type { FactorInfo } from "@blockchain-mfa/shared";
import type {
  EnrollmentFactorFocusRequest,
  EnrollmentFactorView,
} from "../../hooks/useEnrollmentFactor";
import { Button } from "../ui/Button";
import { Card } from "../ui/Card";
import { Skeleton, SkeletonText } from "../ui/Skeleton";
import { useI18n, type I18nContextValue } from "../../hooks/useI18n";

type EnrollmentFactorGateProps = {
  protocol: "ZKPass" | "zkAuth";
  view: EnrollmentFactorView;
  focusRequest: EnrollmentFactorFocusRequest | null;
  onReload(): void;
  onRestart(): void;
  onManage(): void;
  children: React.ReactNode;
};

function factorPresentation(
  t: I18nContextValue["t"],
  protocol: EnrollmentFactorGateProps["protocol"],
  status: FactorInfo["status"]
) {
  // The protocol name is a brand, not a translatable word, so it is interpolated
  // rather than baked into each locale's sentence.
  const title = (key: Parameters<typeof t>[0]) => t(key, { protocol });
  switch (status) {
    case "active":
      return {
        title: title("gate.active.title"),
        description: t("gate.active.desc"),
        tone: "success" as const,
      };
    case "pending":
      return {
        title: title("gate.pending.title"),
        description: t("gate.pending.desc"),
        action: "restart" as const,
      };
    case "pending_chain_confirm":
      return {
        title: title("gate.chainPending.title"),
        description: t("gate.chainPending.desc"),
        action: "reload" as const,
      };
    case "pending_revoke":
      return {
        title: title("gate.pendingRevoke.title"),
        description: t("gate.pendingRevoke.desc"),
        action: "manage" as const,
      };
    case "chain_failed":
      return {
        title: title("gate.chainFailed.title"),
        description: t("gate.chainFailed.desc"),
        action: "restart" as const,
      };
    case "upgrade_required":
      return {
        title: title("gate.upgrade.title"),
        description: t("gate.upgrade.desc"),
        action: "manage" as const,
      };
    case "revoked":
      return {
        title: title("gate.unavailable.title"),
        description: t("gate.revoked.desc"),
      };
    default:
      return {
        title: title("gate.unavailable.title"),
        description: t("gate.unknown.desc", { status }),
      };
  }
}

export function EnrollmentFactorGate({
  protocol,
  view,
  focusRequest,
  onReload,
  onRestart,
  onManage,
  children,
}: EnrollmentFactorGateProps) {
  const { t } = useI18n();
  const handledFocusRequest = React.useRef(0);
  const errorHeadingRef = React.useRef<HTMLHeadingElement>(null);
  const factorHeadingRef = React.useRef<HTMLHeadingElement>(null);
  const enrollmentRef = React.useRef<HTMLDivElement>(null);

  React.useEffect(() => {
    if (!focusRequest || handledFocusRequest.current === focusRequest.id) return;

    let focusTarget: HTMLElement | null = null;
    if (view.kind === "factor" && focusRequest.action === "reload") {
      focusTarget = factorHeadingRef.current;
    } else if (view.kind === "load_error" && focusRequest.action === "reload") {
      focusTarget = errorHeadingRef.current;
    } else if (view.kind === "enrollment") {
      focusTarget = enrollmentRef.current?.querySelector<HTMLElement>(
        "button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [href], [tabindex]:not([tabindex='-1'])"
      ) ?? null;
    }

    if (!focusTarget) return;
    focusTarget.focus();
    handledFocusRequest.current = focusRequest.id;
  }, [focusRequest, view]);

  if (view.kind === "loading") {
    return <Card padding="lg">
      <div className="space-y-4" role="status" aria-live="polite" aria-busy="true">
        <span className="sr-only">{t("gate.loading", { protocol })}</span>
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
          {t("gate.loadErrorTitle", { protocol })}
        </h2>
        <p role="alert" className="text-sm text-danger-600">{view.message}</p>
        <Button className="w-full" onClick={onReload}>{t("gate.tryAgain")}</Button>
      </div>
    </Card>;
  }

  if (view.kind === "enrollment") {
    return <div ref={enrollmentRef} className="contents">{children}</div>;
  }

  const presentation = factorPresentation(t, protocol, view.factor.status);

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
        <Button className="w-full" onClick={onRestart}>{t("gate.restart")}</Button>
      )}
      {presentation.action === "reload" && (
        <Button className="w-full" onClick={onReload}>{t("gate.reload")}</Button>
      )}
      {presentation.action === "manage" && (
        <Button className="w-full" onClick={onManage}>{t("gate.manage")}</Button>
      )}
    </div>
  </Card>;
}
