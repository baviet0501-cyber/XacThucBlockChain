import React from "react";
import { CheckCircle2, ShieldAlert } from "lucide-react";
import type { EnrollmentFactorView } from "../../hooks/useEnrollmentFactor";
import { Button } from "../ui/Button";
import { Card } from "../ui/Card";
import { Skeleton, SkeletonText } from "../ui/Skeleton";

export function EnrollmentFactorGate({
  protocol,
  view,
  onReload,
  children,
}: {
  protocol: "ZKPass" | "zkAuth";
  view: EnrollmentFactorView;
  onReload(): void;
  children: React.ReactNode;
}) {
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
        <h2 className="text-subtitle text-text">Unable to load {protocol} status</h2>
        <p role="alert" className="text-sm text-danger-600">{view.message}</p>
        <Button className="w-full" onClick={onReload}>Try again</Button>
      </div>
    </Card>;
  }

  if (view.kind === "enrollment") return <>{children}</>;

  if (view.factor.status === "active") {
    return <Card padding="lg">
      <div className="space-y-4 text-center">
        <CheckCircle2 className="mx-auto h-10 w-10 text-accent-green-500" />
        <h2 className="text-subtitle text-text">{protocol} is active</h2>
        <p className="text-sm text-text-muted">
          This authentication factor is already active for your account.
        </p>
      </div>
    </Card>;
  }

  return <Card padding="lg">
    <div className="space-y-4 text-center">
      <h2 className="text-subtitle text-text">{protocol} status: {view.factor.status}</h2>
    </div>
  </Card>;
}
