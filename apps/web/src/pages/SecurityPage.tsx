import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  ShieldCheck,
  ShieldPlus,
  Smartphone,
  Fingerprint,
  Activity,
  AlertTriangle,
  Plus,
  Trash2,
} from "lucide-react";
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
} from "../components/ui/Card";
import { Button } from "../components/ui/Button";
import { Input } from "../components/ui/Input";
import { Badge } from "../components/ui/Badge";
import { EmptyState } from "../components/ui/EmptyState";
import { Skeleton } from "../components/ui/Skeleton";
import { toast } from "../components/ui/Toast";
import { factorApi, zkauthApi } from "../api";
import { authorizeWallet, injectedMetaMask, revokeZkAuthRootOnChain } from "../wallet/mfaFlow";
import { createZkAuthRotationSubmission } from "../zkp/zkauthRotation";
import type { FactorInfo } from "@blockchain-mfa/shared";
import { useI18n } from "../hooks/useI18n";
import type { LocaleKey } from "../i18n/en";
import { cn } from "../lib/cn";

export function SecurityPage() {
  const POLL_INTERVAL_MS = 4000;
  const navigate = useNavigate();
  const { t } = useI18n();
  const [factors, setFactors] = useState<FactorInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [revoking, setRevoking] = useState<string | null>(null);
  const [rotating, setRotating] = useState<string | null>(null);
  const [cleaning, setCleaning] = useState<string | null>(null);
  const [rotationTokens, setRotationTokens] = useState<Record<string, string>>({});

  const fetchFactors = async () => {
    try {
      const data = await factorApi.list();
      setFactors(data.factors);
    } catch {
      toast(t("security.loadFailed"), "error");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchFactors();
  }, []);

  useEffect(() => {
    const hasPendingBlockchainFactor = factors.some(
      (factor) =>
        factor.status === "pending_chain_confirm" ||
        factor.status === "pending_revoke"
    );
    if (!hasPendingBlockchainFactor) return;
    const timer = window.setInterval(() => {
      void fetchFactors();
    }, POLL_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [factors]);

  const handleRevoke = async (id: string) => {
    setRevoking(id);
    let operation: Awaited<ReturnType<typeof authorizeWallet>>["operation"] | undefined;
    try {
      const metadata = await factorApi.enrollmentMetadata();
      const authorization = await authorizeWallet(injectedMetaMask(), "revoke", metadata.chainId);
      operation = authorization.operation;
      await factorApi.revoke(id, authorization.walletProofToken);
      toast(t("security.factorRevoked"), "success");
      fetchFactors();
    } catch (err: any) {
      toast(err.error || t("security.revokeFailed"), "error");
    } finally {
      operation?.dispose();
      setRevoking(null);
    }
  };

  const withWalletOperation = async <T,>(
    setLoading: (id: string | null) => void,
    factorId: string,
    work: (ctx: {
      metadata: Awaited<ReturnType<typeof factorApi.enrollmentMetadata>>;
      authorization: Awaited<ReturnType<typeof authorizeWallet>>;
      runWithWallet: <R>(fn: () => Promise<R>) => Promise<R>;
    }) => Promise<T>,
    opts: { errorFallback: string; success: string },
  ): Promise<T | undefined> => {
    setLoading(factorId);
    let operation: Awaited<ReturnType<typeof authorizeWallet>>["operation"] | undefined;
    try {
      const metadata = await factorApi.enrollmentMetadata();
      const authorization = await authorizeWallet(injectedMetaMask(), "rotate", metadata.chainId);
      operation = authorization.operation;
      const runWithWallet = <R,>(fn: () => Promise<R>) => operation?.run(fn) ?? fn();
      const result = await work({ metadata, authorization, runWithWallet });
      toast(opts.success, "success");
      await fetchFactors();
      return result;
    } catch (err: any) {
      toast(err.error || err.message || opts.errorFallback, "error");
      return undefined;
    } finally {
      operation?.dispose();
      setLoading(null);
    }
  };

  const handleCleanup = async (factor: FactorInfo) => {
    if (!factor.zkAuthPreviousRoot || !factor.zkAuthPreviousValidUntil) return;
    if (new Date(factor.zkAuthPreviousValidUntil).getTime() > Date.now()) {
      toast("The previous root is still inside its grace period.", "error");
      return;
    }

    await withWalletOperation(setCleaning, factor.id, async ({ metadata, authorization, runWithWallet }) => {
      const chainTxHash = await runWithWallet(() => revokeZkAuthRootOnChain(
        authorization.provider,
        authorization.account,
        metadata,
        factor.zkAuthPreviousRoot!,
        authorization.operation
      ));
      await runWithWallet(() => zkauthApi.cleanupPreviousRoot({
        factorId: factor.id,
        walletProofToken: authorization.walletProofToken,
        ...(chainTxHash ? { chainTxHash } : {}),
      }));
    }, {
      success: "The previous zkAuth root was revoked and cleared.",
      errorFallback: "Previous root cleanup failed",
    });
  };

  const handleRotate = async (factor: FactorInfo) => {
    const token = rotationTokens[factor.id] ?? "";
    if (!/^\d{6}$/.test(token)) {
      toast("Enter a six-digit authenticator code.", "error");
      return;
    }

    await withWalletOperation(setRotating, factor.id, async ({ authorization, runWithWallet }) => {
      const challenge = await runWithWallet(() => zkauthApi.prepareRotation({
        factorId: factor.id,
        walletProofToken: authorization.walletProofToken,
      }));
      const submission = await runWithWallet(() => createZkAuthRotationSubmission({
        authorization,
        factorId: factor.id,
        challenge,
        token,
      }));
      await runWithWallet(() => zkauthApi.submitRotation(submission));
      setRotationTokens((current) => ({ ...current, [factor.id]: "" }));
    }, {
      success: "zkAuth was extended with a new on-chain root.",
      errorFallback: "zkAuth rotation failed",
    });
  };

  const rotationDue = (factor: FactorInfo) =>
    factor.type === "zk_totp" &&
    factor.status === "active" &&
    Boolean(factor.zkAuthExpiresAt) &&
    new Date(factor.zkAuthExpiresAt!).getTime() <= Date.now() + 15 * 60_000;

  const getFactorIcon = (type: string) => {
    switch (type) {
      case "totp":
        return <Smartphone className="h-5 w-5" />;
      case "zk_passwordless":
        return <Fingerprint className="h-5 w-5" />;
      case "zk_totp":
        return <Activity className="h-5 w-5" />;
      default:
        return <ShieldCheck className="h-5 w-5" />;
    }
  };

  const getFactorColor = (type: string) => {
    switch (type) {
      case "totp":
        return "bg-primary-50 text-primary-600 dark:bg-primary-500/10 dark:text-primary-400";
      case "zk_passwordless":
        return "bg-accent-purple-50 text-accent-purple-600 dark:bg-accent-purple-500/10 dark:text-accent-purple-400";
      case "zk_totp":
        return "bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400";
      default:
        return "bg-surface-100 text-surface-600 dark:bg-surface-800 dark:text-surface-300";
    }
  };

  const getFactorDescKey = (type: string): LocaleKey => {
    switch (type) {
      case "totp":
        return "security.factorDesc.totp";
      case "zk_passwordless":
        return "security.factorDesc.zk_passwordless";
      case "zk_totp":
        return "security.factorDesc.zk_totp";
      default:
        return "security.factorDesc.totp";
    }
  };

  const getStatusLabelKey = (status: FactorInfo["status"]): LocaleKey => {
    switch (status) {
      case "active":
        return "security.statusActive";
      case "pending":
        return "security.statusPending";
      case "pending_chain_confirm":
        return "security.statusPendingChainConfirm";
      case "pending_revoke":
        return "security.statusPendingRevoke";
      case "chain_failed":
        return "security.statusChainFailed";
      case "upgrade_required":
        return "security.statusUpgradeRequired";
      default:
        return "security.statusRevoked";
    }
  };

  const getStatusVariant = (status: FactorInfo["status"]) => {
    switch (status) {
      case "active":
        return "success";
      case "pending":
      case "pending_chain_confirm":
      case "pending_revoke":
        return "warning";
      default:
        return "danger";
    }
  };

  const getStatusHintKey = (status: FactorInfo["status"]): LocaleKey | null => {
    switch (status) {
      case "pending_chain_confirm":
        return "security.statusHint.pending_chain_confirm";
      case "pending_revoke":
        return "security.statusHint.pending_revoke";
      case "chain_failed":
        return "security.statusHint.chain_failed";
      case "upgrade_required":
        return "security.statusHint.upgrade_required";
      default:
        return null;
    }
  };

  const activeCount = factors.filter((f) => f.status === "active").length;
  const failedFactors = factors.filter((f) => f.status === "chain_failed");
  const upgradeFactors = factors.filter((f) => f.status === "upgrade_required");
  const blocksEnrollment = (type: "zk_passwordless" | "zk_totp") => upgradeFactors.some((factor) => factor.type === type);
  const getEnrollRoute = (factor: FactorInfo) => factor.type === "zk_totp" ? "/enroll/zkauth" : "/enroll/zkpass";

  return (
    <div className="space-y-8 animate-fade-in">
      {/* Header */}
      <div>
        <h1 className="text-title text-text">{t("security.title")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("security.subtitle")}</p>
      </div>

      {failedFactors.length > 0 && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>{t("security.failedFactors")}</CardTitle>
              <CardDescription>
                {t("security.failedFactorsDesc")}
              </CardDescription>
            </div>
            <Badge variant="danger" dot size="sm">
              {failedFactors.length}
            </Badge>
          </CardHeader>
          <div className="space-y-3">
            {failedFactors.map((factor) => (
              <div
                key={`failed-${factor.id}`}
                className="flex items-start justify-between rounded-xl border border-danger-200 bg-danger-50/60 p-4 dark:border-danger-500/20 dark:bg-danger-500/5"
              >
                <div className="min-w-0">
                  <p className="text-sm font-semibold text-text">
                    {factor.label || factor.type}
                  </p>
                  <p className="mt-1 text-caption text-text-muted">
                    {t(getFactorDescKey(factor.type))}
                  </p>
                  <p className="mt-2 text-micro text-text-subtle">
                    {t("security.statusHint.chain_failed")}
                  </p>
                </div>
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => navigate(getEnrollRoute(factor))}
                >
                  {t("security.retryEnroll")}
                </Button>
              </div>
            ))}
          </div>
        </Card>
      )}

      {upgradeFactors.length > 0 && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Security upgrade required</CardTitle>
              <CardDescription>Revoke each legacy on-chain record with the bound MetaMask wallet before enrolling its encrypted replacement.</CardDescription>
            </div>
            <Badge variant="danger" dot size="sm">{upgradeFactors.length}</Badge>
          </CardHeader>
          <div className="space-y-3">
            {upgradeFactors.map((factor) => (
              <div key={`upgrade-${factor.id}`} className="flex items-center justify-between rounded-xl border border-danger-200 bg-danger-50/60 p-4 dark:border-danger-500/20 dark:bg-danger-500/5">
                <div>
                  <p className="text-sm font-semibold text-text">{factor.label || factor.type}</p>
                  <p className="mt-1 text-caption text-text-muted">The previous factor has no wallet-encrypted credential envelope and cannot be used to sign in.</p>
                </div>
                <Button variant="danger" size="sm" loading={revoking === factor.id} onClick={() => handleRevoke(factor.id)}>
                  <Trash2 className="h-3.5 w-3.5" /> Revoke legacy factor
                </Button>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* Factors */}
      <Card>
        <CardHeader>
          <div>
            <CardTitle>{t("security.factors")}</CardTitle>
            <CardDescription>
              {t("security.activeCount", { n: activeCount })}
            </CardDescription>
          </div>
          <div className="flex gap-2">
            <Button size="sm" disabled={blocksEnrollment("zk_passwordless")} onClick={() => navigate("/enroll/zkpass")}><Plus className="h-3.5 w-3.5" /> ZKPass</Button>
            <Button size="sm" variant="secondary" disabled={blocksEnrollment("zk_totp")} onClick={() => navigate("/enroll/zkauth")}><Plus className="h-3.5 w-3.5" /> zkAuth</Button>
          </div>
        </CardHeader>

        {loading ? (
          <div className="space-y-4">
            {[1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-20 w-full rounded-xl" />
            ))}
          </div>
        ) : factors.length === 0 ? (
          <EmptyState
            icon={ShieldPlus}
            title={t("security.noFactors")}
            description={t("security.noFactorsDesc")}
            action={
              <Button size="sm" onClick={() => navigate("/enroll/zkpass")}>
                <Plus className="h-3.5 w-3.5" />
                {t("security.enrollFactor")}
              </Button>
            }
          />
        ) : (
          <div className="space-y-3 stagger-children">
            {factors.map((f) => (
              <div
                key={f.id}
                data-factor-id={f.id}
                className="flex items-start justify-between rounded-xl border border-border-default bg-surface-card-hover p-4 transition-all duration-150 hover:border-border-strong hover:bg-surface-card-active"
              >
                <div className="flex items-start gap-4">
                  <div
                    className={cn(
                      "flex h-11 w-11 shrink-0 items-center justify-center rounded-xl",
                      getFactorColor(f.type),
                    )}
                  >
                    {getFactorIcon(f.type)}
                  </div>
                  <div>
                    <div className="flex items-center gap-2">
                      <p className="text-sm font-semibold text-text">
                        {f.label || f.type}
                      </p>
                      <Badge
                        variant={getStatusVariant(f.status)}
                        dot
                        size="sm"
                      >
                        {t(getStatusLabelKey(f.status))}
                      </Badge>
                    </div>
                    <p className="mt-0.5 text-caption text-text-muted">
                      {t(getFactorDescKey(f.type))}
                    </p>
                    {getStatusHintKey(f.status) && (
                      <p className="mt-1 text-micro text-text-subtle">
                        {t(getStatusHintKey(f.status)!)}
                      </p>
                    )}
                    {f.type === "zk_totp" && f.zkAuthBaseStep !== undefined && (
                      <p className="mt-1 text-micro text-text-subtle">
                        Epoch {f.zkAuthEpoch ?? 0} · expires {f.zkAuthExpiresAt
                          ? new Date(f.zkAuthExpiresAt).toLocaleString()
                          : "unknown"}
                      </p>
                    )}
                    {f.type === "zk_totp" && f.zkAuthPayloadVersion === 1 && (
                      <p className="mt-1 text-micro text-danger-600">
                        This legacy factor must be revoked and enrolled once more before continuous rotation is available.
                      </p>
                    )}
                    {f.zkAuthPreviousRootPendingCleanup && (
                      <p className="mt-1 text-micro text-accent-yellow-600">
                        The previous on-chain root is awaiting cleanup; application challenges no longer use it after the grace period.
                      </p>
                    )}
                    {f.confirmedAt && (
                      <p className="mt-1 text-micro text-text-subtle">
                        {t("security.confirmedOn", {
                          date: new Date(f.confirmedAt).toLocaleDateString(),
                        })}
                      </p>
                    )}
                  </div>
                </div>

                {f.status === "active" && (
                  <div className="flex min-w-44 flex-col items-end gap-2">
                    {f.zkAuthPreviousRootPendingCleanup &&
                      f.zkAuthPreviousValidUntil &&
                      new Date(f.zkAuthPreviousValidUntil).getTime() <= Date.now() && (
                        <Button
                          variant="secondary"
                          size="sm"
                          className="w-44"
                          loading={cleaning === f.id}
                          onClick={() => void handleCleanup(f)}
                        >
                          Clean previous root
                        </Button>
                      )}
                    {rotationDue(f) && f.zkAuthPayloadVersion === 2 && (
                      <div className="w-44 space-y-2">
                        <Input
                          label="Authenticator code"
                          inputMode="numeric"
                          maxLength={6}
                          value={rotationTokens[f.id] ?? ""}
                          onChange={(event) => setRotationTokens((current) => ({
                            ...current,
                            [f.id]: event.target.value.replace(/\D/g, "").slice(0, 6),
                          }))}
                        />
                        <Button
                          variant="secondary"
                          size="sm"
                          className="w-full"
                          loading={rotating === f.id}
                          onClick={() => void handleRotate(f)}
                        >
                          Extend zkAuth
                        </Button>
                      </div>
                    )}
                    <Button
                      variant="danger"
                      size="sm"
                      loading={revoking === f.id}
                      onClick={() => handleRevoke(f.id)}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      {t("security.revoke")}
                    </Button>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Security Tips */}
      <Card>
        <CardHeader>
          <CardTitle>{t("security.tipsTitle")}</CardTitle>
        </CardHeader>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <TipCard
            icon={ShieldCheck}
            title={t("security.tip.multiFactor.title")}
            description={t("security.tip.multiFactor.desc")}
            tone="primary"
          />
          <TipCard
            icon={Smartphone}
            title={t("security.tip.authenticator.title")}
            description={t("security.tip.authenticator.desc")}
            tone="green"
          />
          <TipCard
            icon={Fingerprint}
            title={t("security.tip.zkpass.title")}
            description={t("security.tip.zkpass.desc")}
            tone="purple"
          />
          <TipCard
            icon={AlertTriangle}
            title={t("security.tip.recovery.title")}
            description={t("security.tip.recovery.desc")}
            tone="yellow"
          />
        </div>
      </Card>
    </div>
  );
}

function TipCard({
  icon: Icon,
  title,
  description,
  tone,
}: {
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  description: string;
  tone: "primary" | "green" | "purple" | "yellow";
}) {
  const bgMap = {
    primary: "bg-primary-50 dark:bg-primary-500/5",
    green: "bg-accent-green-50 dark:bg-accent-green-500/5",
    purple: "bg-accent-purple-50 dark:bg-accent-purple-500/5",
    yellow: "bg-accent-yellow-50 dark:bg-accent-yellow-500/5",
  };
  const iconMap = {
    primary: "text-primary-600 dark:text-primary-400",
    green: "text-accent-green-600 dark:text-accent-green-400",
    purple: "text-accent-purple-600 dark:text-accent-purple-400",
    yellow: "text-accent-yellow-600 dark:text-accent-yellow-400",
  };

  return (
    <div className={cn("rounded-xl p-4 transition-colors hover:brightness-95 dark:hover:brightness-110", bgMap[tone])}>
      <Icon className={cn("mb-2 h-5 w-5", iconMap[tone])} />
      <h4 className="text-sm font-semibold text-text">{title}</h4>
      <p className="mt-1 text-caption leading-relaxed text-text-muted">
        {description}
      </p>
    </div>
  );
}
