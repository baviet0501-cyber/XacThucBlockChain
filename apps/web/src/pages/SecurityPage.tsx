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
import { Badge } from "../components/ui/Badge";
import { EmptyState } from "../components/ui/EmptyState";
import { Skeleton } from "../components/ui/Skeleton";
import { toast } from "../components/ui/Toast";
import { blockchainApi, factorApi } from "../api";
import type { FactorInfo } from "@blockchain-mfa/shared";
import { useI18n } from "../hooks/useI18n";
import type { LocaleKey } from "../i18n/en";
import { cn } from "../lib/cn";
import type { BlockchainStatusResponse } from "@blockchain-mfa/shared";

export function SecurityPage() {
  const POLL_INTERVAL_MS = 4000;
  const navigate = useNavigate();
  const { t } = useI18n();
  const [factors, setFactors] = useState<FactorInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [revoking, setRevoking] = useState<string | null>(null);
  const [blockchainStatus, setBlockchainStatus] = useState<BlockchainStatusResponse | null>(null);
  const [zkauthTreeMissing, setZkauthTreeMissing] = useState(false);
  const [zkauthTreeStale, setZkauthTreeStale] = useState(false);
  const [restoringZkAuthTree, setRestoringZkAuthTree] = useState(false);
  const [rotatingZkAuthTree, setRotatingZkAuthTree] = useState(false);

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
    blockchainApi
      .status()
      .then(setBlockchainStatus)
      .catch(() => {
        setBlockchainStatus(null);
      });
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

  useEffect(() => {
    let active = true;
    (async () => {
      const hasActiveZkAuth = factors.some(
        (factor) => factor.type === "zk_totp" && factor.status === "active"
      );
      if (!hasActiveZkAuth) {
        if (active) {
          setZkauthTreeMissing(false);
          setZkauthTreeStale(false);
        }
        return;
      }
      const { getStoredZkAuthTree, hasStoredZkAuthTree, isZkAuthTreeStale } = await import("../zkp/zkauth");
      const hasTree = hasStoredZkAuthTree();
      const treeJson = getStoredZkAuthTree();
      if (active) {
        setZkauthTreeMissing(!hasTree);
        setZkauthTreeStale(treeJson ? isZkAuthTreeStale(treeJson) : false);
      }
    })();
    return () => {
      active = false;
    };
  }, [factors]);

  const handleRevoke = async (id: string) => {
    setRevoking(id);
    try {
      await factorApi.revoke(id);
      toast(t("security.factorRevoked"), "success");
      fetchFactors();
    } catch (err: any) {
      toast(err.error || t("security.revokeFailed"), "error");
    } finally {
      setRevoking(null);
    }
  };

  const handleRestoreZkAuthTree = async () => {
    setRestoringZkAuthTree(true);
    try {
      const { syncZkAuthTreeFromServer } = await import("../zkp/zkauth");
      const tree = await syncZkAuthTreeFromServer(factorApi.zkauthTree);
      setZkauthTreeMissing(false);
      const { isZkAuthTreeStale } = await import("../zkp/zkauth");
      setZkauthTreeStale(isZkAuthTreeStale(tree.treeJson));
      toast(t("security.zkauthRestoreSuccess"), "success");
    } catch (err: any) {
      toast(err.error || t("security.zkauthRestoreFailed"), "error");
    } finally {
      setRestoringZkAuthTree(false);
    }
  };

  const handleRotateZkAuthTree = async () => {
    setRotatingZkAuthTree(true);
    try {
      const {
        getStoredZkAuthTree,
        rotateZkAuthTree,
        storeZkAuthTree,
        syncZkAuthTreeFromServer,
      } = await import("../zkp/zkauth");

      let treeJson = getStoredZkAuthTree();
      if (!treeJson) {
        const restored = await syncZkAuthTreeFromServer(factorApi.zkauthTree);
        treeJson = restored.treeJson;
      }
      if (!treeJson) {
        throw new Error(t("security.zkauthRotateFailed"));
      }

      const nextTree = await rotateZkAuthTree(treeJson);
      storeZkAuthTree(nextTree.treeJson, nextTree.merkleRoot);

      await factorApi.zkauthRotate({
        merkleRoot: nextTree.merkleRoot,
        treeStorageUri: `local:zkauth:${Date.now()}`,
        treeJson: nextTree.treeJson,
        chainId: blockchainStatus?.chainId ?? 10,
      });

      setZkauthTreeMissing(false);
      setZkauthTreeStale(false);
      toast(t("security.zkauthRotateSuccess"), "success");
      await fetchFactors();
    } catch (err: any) {
      toast(err.error || err.message || t("security.zkauthRotateFailed"), "error");
    } finally {
      setRotatingZkAuthTree(false);
    }
  };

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
      default:
        return null;
    }
  };

  const activeCount = factors.filter((f) => f.status === "active").length;
  const failedFactors = factors.filter((f) => f.status === "chain_failed");
  const getEnrollRoute = (type: string) => {
    switch (type) {
      case "totp":
        return "/enroll/totp";
      case "zk_passwordless":
        return "/enroll/zkpass";
      case "zk_totp":
        return "/enroll/zkauth";
      default:
        return "/enroll/totp";
    }
  };

  return (
    <div className="space-y-8 animate-fade-in">
      {/* Header */}
      <div>
        <h1 className="text-title text-text">{t("security.title")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("security.subtitle")}</p>
      </div>

      {blockchainStatus && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>{t("security.blockchainStatus")}</CardTitle>
              <CardDescription>
                {t("security.blockchainStatusDesc")}
              </CardDescription>
            </div>
            <Badge
              variant={blockchainStatus.connected ? "success" : "warning"}
              dot
              size="sm"
            >
              {blockchainStatus.connected
                ? t("security.chainConnected")
                : blockchainStatus.anchorMode === "simulated"
                  ? t("security.chainSimulated")
                  : t("security.chainOffline")}
            </Badge>
          </CardHeader>
          <div className="grid gap-3 sm:grid-cols-3">
            <StatusStat
              label={t("security.blockchainMode")}
              value={blockchainStatus.anchorMode}
            />
            <StatusStat
              label={t("security.blockchainContracts")}
              value={String(blockchainStatus.contracts.length)}
            />
            <StatusStat
              label={t("security.blockchainHeight")}
              value={blockchainStatus.blockNumber?.toString() ?? "—"}
            />
          </div>
        </Card>
      )}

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
                  onClick={() => navigate(getEnrollRoute(factor.type))}
                >
                  {t("security.retryEnroll")}
                </Button>
              </div>
            ))}
          </div>
        </Card>
      )}

      {zkauthTreeMissing && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>{t("security.zkauthRecoveryTitle")}</CardTitle>
              <CardDescription>
                {t("security.zkauthRecoveryDesc")}
              </CardDescription>
            </div>
            <Badge variant="warning" dot size="sm">
              {t("security.statusPending")}
            </Badge>
          </CardHeader>
          <div className="flex flex-col gap-3 rounded-xl border border-accent-yellow-200 bg-accent-yellow-50/60 p-4 dark:border-accent-yellow-500/20 dark:bg-accent-yellow-500/10 sm:flex-row sm:items-center sm:justify-between">
            <p className="text-sm text-text-muted">
              {t("security.zkauthRecoveryHint")}
            </p>
            <Button
              size="sm"
              variant="secondary"
              loading={restoringZkAuthTree}
              onClick={handleRestoreZkAuthTree}
            >
              {t("security.zkauthRestore")}
            </Button>
          </div>
        </Card>
      )}

      {!zkauthTreeMissing && zkauthTreeStale && (
        <Card>
          <CardHeader>
            <div>
              <CardTitle>{t("security.zkauthRotationTitle")}</CardTitle>
              <CardDescription>
                {t("security.zkauthRotationDesc")}
              </CardDescription>
            </div>
            <Badge variant="warning" dot size="sm">
              {t("security.statusPending")}
            </Badge>
          </CardHeader>
          <div className="flex flex-col gap-3 rounded-xl border border-accent-yellow-200 bg-accent-yellow-50/60 p-4 dark:border-accent-yellow-500/20 dark:bg-accent-yellow-500/10 sm:flex-row sm:items-center sm:justify-between">
            <p className="text-sm text-text-muted">
              {t("security.zkauthRotationHint")}
            </p>
            <Button
              size="sm"
              variant="secondary"
              loading={rotatingZkAuthTree}
              onClick={handleRotateZkAuthTree}
            >
              {t("security.zkauthRotate")}
            </Button>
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
          <Button size="sm" onClick={() => navigate("/enroll/totp")}>
            <Plus className="h-3.5 w-3.5" />
            {t("security.addFactor")}
          </Button>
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
              <Button size="sm" onClick={() => navigate("/enroll/totp")}>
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
                  <Button
                    variant="danger"
                    size="sm"
                    loading={revoking === f.id}
                    onClick={() => handleRevoke(f.id)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    {t("security.revoke")}
                  </Button>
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

function StatusStat({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-xl border border-border-default bg-surface-card-hover p-4">
      <p className="text-micro uppercase tracking-wide text-text-subtle">
        {label}
      </p>
      <p className="mt-1 text-sm font-semibold text-text">{value}</p>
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
