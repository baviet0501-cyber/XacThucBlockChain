import { forwardRef } from "react";
import { AlertTriangle, CheckCircle2, ShieldCheck } from "lucide-react";
import { FactorStatus, FactorType, type FactorInfo } from "@blockchain-mfa/shared";
import { Badge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { useI18n } from "../../hooks/useI18n";
import type { LocaleKey } from "../../i18n/en";
import { cn } from "../../lib/cn";
import type { WalletMfaPresentationState } from "../../wallet/factorState";

const statusKeys: Record<FactorStatus, LocaleKey> = {
  [FactorStatus.Active]: "security.statusActive",
  [FactorStatus.Pending]: "security.statusPending",
  [FactorStatus.PendingChainConfirm]: "security.statusPendingChainConfirm",
  [FactorStatus.PendingRevoke]: "security.statusPendingRevoke",
  [FactorStatus.ChainFailed]: "security.statusChainFailed",
  [FactorStatus.Revoked]: "security.statusRevoked",
};

export function factorStatusKey(status: FactorStatus): LocaleKey {
  return statusKeys[status];
}

export function factorStatusVariant(status: FactorStatus): "success" | "warning" | "danger" {
  switch (status) {
    case FactorStatus.Active:
      return "success";
    case FactorStatus.Pending:
    case FactorStatus.PendingChainConfirm:
    case FactorStatus.PendingRevoke:
      return "warning";
    case FactorStatus.ChainFailed:
    case FactorStatus.Revoked:
      return "danger";
  }
}

interface WalletMfaStatusCardProps {
  factors: FactorInfo[];
  state: Exclude<WalletMfaPresentationState, "absent">;
  focused: boolean;
  onManage: () => void;
}

function statusFor(factors: FactorInfo[], type: FactorType): FactorStatus | undefined {
  const matching = factors.filter((factor) => factor.type === type);
  return matching.find((factor) => factor.status !== FactorStatus.Active)?.status
    ?? matching[0]?.status;
}

export const WalletMfaStatusCard = forwardRef<HTMLDivElement, WalletMfaStatusCardProps>(
  function WalletMfaStatusCard({ factors, state, focused, onManage }, ref) {
    const { t } = useI18n();
    const rows = [
      { type: FactorType.ZkPasswordless, label: "ZKPass" },
      { type: FactorType.ZkTotp, label: t("walletMfa.statusZkAuth") },
    ];
    const verified = state === "active";

    return (
      <div
        ref={ref}
        id="wallet-mfa-status"
        tabIndex={-1}
        data-testid="wallet-mfa-status-card"
        data-state={state}
        data-focused={String(focused)}
        className={cn(
          "rounded-lg border border-border-default bg-surface-card-hover p-4 outline-none transition-shadow focus:ring-1 focus:ring-primary-500 focus:ring-offset-2 focus:ring-offset-surface-card",
          focused && "ring-2 ring-primary-500 ring-offset-2 ring-offset-surface-card",
        )}
      >
        <div className="flex items-start justify-between gap-3">
          <div className="flex min-w-0 gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            </div>
            <div className="min-w-0">
              <h4 className="text-sm font-semibold text-text">{t("walletMfa.statusTitle")}</h4>
              <p className="mt-0.5 text-micro text-text-subtle">{t("walletMfa.statusNetwork")}</p>
            </div>
          </div>
          <div className={cn(
            "flex shrink-0 items-center gap-1.5 text-xs font-semibold",
            verified ? "text-accent-green-600 dark:text-accent-green-400" : "text-accent-yellow-700 dark:text-accent-yellow-400",
          )}>
            {verified
              ? <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
              : <AlertTriangle className="h-4 w-4" aria-hidden="true" />}
            <span>{t(verified ? "walletMfa.statusVerified" : "walletMfa.statusAttention")}</span>
          </div>
        </div>

        <div className="mt-3 divide-y divide-border-default">
          {rows.map((row) => {
            const status = statusFor(factors, row.type);
            return (
              <div key={row.type} className="flex items-center justify-between gap-3 py-2 first:pt-0">
                <span className="text-sm font-medium text-text">{row.label}</span>
                <Badge
                  size="sm"
                  variant={status ? factorStatusVariant(status) : "neutral"}
                  dot
                >
                  {status ? t(factorStatusKey(status)) : t("walletMfa.statusMissing")}
                </Badge>
              </div>
            );
          })}
        </div>

        <div className="mt-2 flex justify-end">
          <Button size="sm" variant="secondary" onClick={onManage}>
            {t("walletMfa.statusManage")}
          </Button>
        </div>
      </div>
    );
  },
);
