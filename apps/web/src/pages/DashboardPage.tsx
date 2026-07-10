import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import {
  ShieldCheck,
  CheckCircle2,
  Fingerprint,
  Activity,
  ArrowRight,
  Plus,
  Clock,
  KeyRound,
  ScrollText,
} from "lucide-react";
import { Card, CardHeader, CardTitle } from "../components/ui/Card";
import { Badge } from "../components/ui/Badge";
import { StatCard } from "../components/ui/StatCard";
import { EmptyState } from "../components/ui/EmptyState";
import { Skeleton } from "../components/ui/Skeleton";
import { Button } from "../components/ui/Button";
import { auditApi } from "../api";
import type { AuditEventResponse } from "@blockchain-mfa/shared";
import { useI18n } from "../hooks/useI18n";
import type { LocaleKey } from "../i18n/en";
import { cn } from "../lib/cn";
import { useWalletMfaFactorState } from "../hooks/useWalletMfaFactorState";
import { nonWalletMfaFactors, walletMfaFactors } from "../wallet/factorState";
import {
  factorStatusKey,
  factorStatusVariant,
  WalletMfaStatusCard,
} from "../components/wallet/WalletMfaStatusCard";

interface DashboardProps {
  userEmail?: string;
  userName?: string;
}

function getGreetingKey(): LocaleKey {
  const h = new Date().getHours();
  if (h < 12) return "dashboard.greeting.morning";
  if (h < 18) return "dashboard.greeting.afternoon";
  return "dashboard.greeting.evening";
}

function formatTimeAgo(dateStr: string, t: (key: LocaleKey, vars?: Record<string, string | number>) => string): string {
  const diff = Date.now() - new Date(dateStr).getTime();
  const mins = Math.floor(diff / 60_000);
  if (mins < 1) return t("dashboard.justNow");
  if (mins < 60) return t("dashboard.minutesAgo", { n: mins });
  const hours = Math.floor(mins / 60);
  if (hours < 24) return t("dashboard.hoursAgo", { n: hours });
  const days = Math.floor(hours / 24);
  return t("dashboard.daysAgo", { n: days });
}

function getFactorIcon(type: string) {
  switch (type) {
    case "totp":
      return <ShieldCheck className="h-4 w-4" />;
    case "zk_passwordless":
      return <Fingerprint className="h-4 w-4" />;
    case "zk_totp":
      return <Activity className="h-4 w-4" />;
    default:
      return <ShieldCheck className="h-4 w-4" />;
  }
}

function getFactorIconBg(type: string) {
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
}

export function DashboardPage({
  userEmail,
  userName,
}: DashboardProps) {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const focusWalletMfa = searchParams.get("focus") === "wallet-mfa";
  const { t } = useI18n();
  const {
    factors,
    state: walletMfaState,
    loading: factorLoading,
    error: factorError,
    reload: reloadFactors,
  } = useWalletMfaFactorState();
  const [recentEvents, setRecentEvents] = useState<AuditEventResponse[]>([]);
  const [auditLoading, setAuditLoading] = useState(true);
  const [auditError, setAuditError] = useState(false);
  const [walletMfaFocused, setWalletMfaFocused] = useState(false);
  const walletMfaRef = useRef<HTMLDivElement>(null);
  const auditRequestIdRef = useRef(0);
  const boundFactors = useMemo(() => walletMfaFactors(factors), [factors]);
  const otherFactors = useMemo(() => nonWalletMfaFactors(factors), [factors]);

  const loadAudit = useCallback(async () => {
    const requestId = ++auditRequestIdRef.current;
    setAuditLoading(true);
    setAuditError(false);
    try {
      const eventData = await auditApi.events({ page: 1, limit: 5 });
      if (requestId === auditRequestIdRef.current) {
        setRecentEvents(eventData.events);
      }
    } catch {
      if (requestId === auditRequestIdRef.current) {
        setAuditError(true);
      }
    } finally {
      if (requestId === auditRequestIdRef.current) {
        setAuditLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadAudit();
    return () => {
      auditRequestIdRef.current += 1;
    };
  }, [loadAudit]);

  useEffect(() => {
    if (!focusWalletMfa) {
      setWalletMfaFocused(false);
      return;
    }
    if (factorLoading || factorError || walletMfaState === "absent") return;

    walletMfaRef.current?.scrollIntoView({ behavior: "smooth", block: "center" });
    walletMfaRef.current?.focus({ preventScroll: true });
    setWalletMfaFocused(true);
    const timer = window.setTimeout(() => setWalletMfaFocused(false), 2500);
    return () => window.clearTimeout(timer);
  }, [factorError, factorLoading, focusWalletMfa, walletMfaState]);

  const activeFactors = factors.filter((f) => f.status === "active");
  const successCount = recentEvents.filter(
    (e) => e.outcome === "success",
  ).length;
  const factorUnavailable = factorLoading || factorError;
  const auditUnavailable = auditLoading || auditError;

  return (
    <div className="space-y-8 animate-fade-in">
      {/* Welcome header */}
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-title text-text">
            {t(getGreetingKey())}{userName ? `, ${userName}` : ""}
          </h1>
          <p className="mt-1 text-sm text-text-muted">
            {userEmail
              ? t("dashboard.overview")
              : t("dashboard.manageFactors")}
          </p>
        </div>
      </div>

      {/* Quick actions */}
      <div className="flex flex-wrap gap-2">
        <Button
          variant="subtle"
          size="sm"
          onClick={() => navigate("/wallet-mfa")}
        >
          <KeyRound className="h-3.5 w-3.5" />
          {t("dashboard.enrollMfa")}
        </Button>
        <Button
          variant="subtle"
          size="sm"
          onClick={() => navigate("/audit")}
        >
          <ScrollText className="h-3.5 w-3.5" />
          {t("dashboard.viewAudit")}
        </Button>
        <Button
          variant="subtle"
          size="sm"
          onClick={() => navigate("/security")}
        >
          <ShieldCheck className="h-3.5 w-3.5" />
          {t("nav.security")}
        </Button>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          label={t("dashboard.stat.activeFactors")}
          value={factorUnavailable ? "—" : activeFactors.length}
          icon={ShieldCheck}
          tone="primary"
          loading={factorLoading}
        />
        <StatCard
          label={t("dashboard.stat.totalFactors")}
          value={factorUnavailable ? "—" : factors.length}
          icon={Fingerprint}
          tone="purple"
          loading={factorLoading}
        />
        <StatCard
          label={t("dashboard.stat.recentSuccess")}
          value={auditUnavailable ? "—" : successCount}
          icon={CheckCircle2}
          tone="green"
          loading={auditLoading}
        />
        <StatCard
          label={t("dashboard.stat.recentEvents")}
          value={auditUnavailable ? "—" : recentEvents.length}
          icon={Activity}
          tone="yellow"
          loading={auditLoading}
        />
      </div>

      {/* Two-column: Factors + Events */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Factors */}
        <Card>
          <CardHeader>
            <CardTitle>{t("dashboard.factors")}</CardTitle>
            {!factorLoading && !factorError && (
              <Button size="sm" variant="secondary" onClick={() => navigate("/wallet-mfa")}>
                <Plus className="h-3.5 w-3.5" />
                {t("dashboard.add")}
              </Button>
            )}
          </CardHeader>

          {factorLoading ? (
            <div className="space-y-3">
              {[1, 2, 3].map((i) => (
                <Skeleton key={i} className="h-14 w-full rounded-lg" />
              ))}
            </div>
          ) : factorError ? (
            <div role="alert" className="rounded-lg border border-accent-red-200 bg-accent-red-50 p-4 text-sm text-accent-red-700 dark:border-accent-red-500/30 dark:bg-accent-red-500/10 dark:text-accent-red-300">
              <p>{t("walletMfa.statusLoadFailed")}</p>
              <Button className="mt-3" size="sm" variant="secondary" onClick={() => void reloadFactors()}>
                {t("walletMfa.statusRetry")}
              </Button>
            </div>
          ) : walletMfaState === "absent" && otherFactors.length === 0 ? (
            <EmptyState
              icon={ShieldCheck}
              title={t("dashboard.noFactors")}
              description={t("dashboard.noFactorsDesc")}
              action={
                <Button size="sm" onClick={() => navigate("/wallet-mfa")}>
                  <Plus className="h-3.5 w-3.5" />
                  {t("dashboard.enrollFactor")}
                </Button>
              }
            />
          ) : (
            <div className="space-y-2 stagger-children">
              {walletMfaState !== "absent" && (
                <WalletMfaStatusCard
                  ref={walletMfaRef}
                  factors={boundFactors}
                  state={walletMfaState}
                  focused={walletMfaFocused}
                  onManage={() => navigate("/security")}
                />
              )}
              {otherFactors.map((f) => (
                <div
                  key={f.id}
                  className="flex items-center justify-between rounded-lg border border-border-default bg-surface-card-hover px-3 py-3 transition-all duration-150 hover:border-border-strong hover:bg-surface-card-active"
                >
                  <div className="flex items-center gap-3">
                    <div
                      className={cn(
                        "flex h-9 w-9 items-center justify-center rounded-lg",
                        getFactorIconBg(f.type),
                      )}
                    >
                      {getFactorIcon(f.type)}
                    </div>
                    <div>
                      <p className="text-sm font-medium text-text">
                        {f.label || f.type}
                      </p>
                      <p className="text-micro text-text-subtle">{f.type}</p>
                    </div>
                  </div>
                  <Badge
                    variant={factorStatusVariant(f.status)}
                    dot
                  >
                    {t(factorStatusKey(f.status))}
                  </Badge>
                </div>
              ))}
            </div>
          )}
        </Card>

        {/* Recent Audit Events */}
        <Card>
          <CardHeader>
            <CardTitle>{t("dashboard.recentActivity")}</CardTitle>
            <button
              onClick={() => navigate("/audit")}
              className="flex items-center gap-1 text-micro font-semibold text-primary-600 hover:text-primary-700 dark:text-primary-400"
            >
              {t("dashboard.viewAll")} <ArrowRight className="h-3 w-3" />
            </button>
          </CardHeader>

          {auditLoading ? (
            <div className="space-y-3">
              {[1, 2, 3].map((i) => (
                <Skeleton key={i} className="h-12 w-full rounded-lg" />
              ))}
            </div>
          ) : auditError ? (
            <div role="alert" className="rounded-lg border border-accent-red-200 bg-accent-red-50 p-4 text-sm text-accent-red-700 dark:border-accent-red-500/30 dark:bg-accent-red-500/10 dark:text-accent-red-300">
              <p>{t("dashboard.auditLoadFailed")}</p>
              <Button className="mt-3" size="sm" variant="secondary" onClick={() => void loadAudit()}>
                {t("walletMfa.statusRetry")}
              </Button>
            </div>
          ) : recentEvents.length === 0 ? (
            <EmptyState
              icon={Clock}
              title={t("dashboard.noEvents")}
              description={t("dashboard.noEventsDesc")}
            />
          ) : (
            <div className="divide-y divide-border-default stagger-children">
              {recentEvents.map((event) => (
                <div
                  key={event.id}
                  className="flex items-center justify-between py-3 first:pt-0 last:pb-0"
                >
                  <div className="flex items-center gap-3">
                    <div
                      className={cn(
                        "h-2 w-2 rounded-full",
                        event.outcome === "success"
                          ? "bg-accent-green-500"
                          : "bg-accent-red-500",
                      )}
                    />
                    <div>
                      <p className="text-sm font-medium text-text">
                        {event.eventType}
                      </p>
                      <p className="text-micro text-text-subtle">
                        {event.actor?.email || t("dashboard.anonymous")}
                        {event.reason ? ` · ${event.reason}` : ""}
                      </p>
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <Badge
                      variant={
                        event.anchorStatus === "anchored"
                          ? "success"
                          : event.anchorStatus === "simulated"
                            ? "warning"
                            : "neutral"
                      }
                      size="sm"
                    >
                      {event.anchorStatus}
                    </Badge>
                    <span className="text-micro text-text-subtle">
                      {formatTimeAgo(event.createdAt, t)}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  );
}
