import React from "react";
import { Navigate } from "react-router-dom";
import { Button } from "../components/ui/Button";
import { Card } from "../components/ui/Card";
import { useI18n } from "../hooks/useI18n";
import { useWalletMfaFactorState } from "../hooks/useWalletMfaFactorState";
import { isLegacyZkFactor } from "../wallet/factorState";
import { EnrollWalletMfaPage } from "./EnrollWalletMfaPage";

function WalletMfaStatusError({ reload }: { reload: () => Promise<void> }) {
  const { t } = useI18n();

  return (
    <div className="flex min-h-[50vh] items-center justify-center p-6">
      <Card className="w-full max-w-md text-center">
        <p role="alert" className="mb-4 text-sm text-accent-red-600 dark:text-accent-red-400">
          {t("walletMfa.statusLoadFailed")}
        </p>
        <Button type="button" onClick={() => void reload()}>
          {t("walletMfa.statusRetry")}
        </Button>
      </Card>
    </div>
  );
}

function WalletMfaResolution({ enroll }: { enroll: boolean }) {
  const { t } = useI18n();
  const { factors, state, loading, error, reload } = useWalletMfaFactorState();

  if (loading) {
    return (
      <div className="flex min-h-[50vh] items-center justify-center text-sm text-text-muted">
        {t("common.loading")}
      </div>
    );
  }

  if (error) return <WalletMfaStatusError reload={reload} />;
  if (factors.some(isLegacyZkFactor)) return <Navigate to="/security" replace />;
  if (state === "active") return <Navigate to="/?focus=wallet-mfa" replace />;
  if (state === "attention") return <Navigate to="/security" replace />;
  if (enroll) return <EnrollWalletMfaPage />;
  return <Navigate to="/enroll/wallet-mfa" replace />;
}

export function WalletMfaEntryPage() {
  return <WalletMfaResolution enroll={false} />;
}

export function AuthenticatedWalletEnrollmentPage() {
  return <WalletMfaResolution enroll />;
}
