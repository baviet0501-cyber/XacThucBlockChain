import React from "react";
import {
  ScrollText,
  CheckCircle2,
  Link2,
  AlertCircle,
  Clock3,
  Filter,
  ChevronLeft,
  ChevronRight,
  Inbox,
} from "lucide-react";
import { Card, CardHeader, CardTitle } from "../components/ui/Card";
import { Badge } from "../components/ui/Badge";
import { Button } from "../components/ui/Button";
import { StatCard } from "../components/ui/StatCard";
import { EmptyState } from "../components/ui/EmptyState";
import { Skeleton } from "../components/ui/Skeleton";
import { useAudits } from "../hooks/useAudits";
import { useI18n } from "../hooks/useI18n";
import type { LocaleKey } from "../i18n/en";
import { cn } from "../lib/cn";

function formatTimeAgo(
  dateStr: string,
  t: (key: LocaleKey, vars?: Record<string, string | number>) => string,
): string {
  const diff = Date.now() - new Date(dateStr).getTime();
  const mins = Math.floor(diff / 60_000);
  if (mins < 1) return t("dashboard.justNow");
  if (mins < 60) return t("dashboard.minutesAgo", { n: mins });
  const hours = Math.floor(mins / 60);
  if (hours < 24) return t("dashboard.hoursAgo", { n: hours });
  const days = Math.floor(hours / 24);
  return t("dashboard.daysAgo", { n: days });
}

export function AuditPage() {
  const { t } = useI18n();
  const {
    events,
    stats,
    pagination,
    loading,
    page,
    setPage,
    filter,
    setFilter,
  } = useAudits();

  return (
    <div className="space-y-8 animate-fade-in">
      {/* Header */}
      <div>
        <h1 className="text-title text-text">{t("audit.title")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("audit.subtitle")}</p>
      </div>

      {/* Stats */}
      {stats && (
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-7">
          <StatCard
            label={t("audit.stat.total")}
            value={stats.totalEvents}
            icon={ScrollText}
            tone="primary"
            loading={loading}
          />
          <StatCard
            label={t("audit.stat.successRate")}
            value={`${stats.successRate.toFixed(1)}%`}
            icon={CheckCircle2}
            tone="green"
            loading={loading}
          />
          <StatCard
            label={t("audit.stat.anchored")}
            value={stats.anchoredCount}
            icon={Link2}
            tone="purple"
            loading={loading}
          />
          <StatCard
            label={t("audit.stat.simulated")}
            value={stats.simulatedCount}
            icon={AlertCircle}
            tone="yellow"
            loading={loading}
          />
          <StatCard
            label={t("audit.stat.queued")}
            value={stats.queuedCount}
            icon={Clock3}
            tone="yellow"
            loading={loading}
          />
          <StatCard
            label={t("audit.stat.retryDue")}
            value={stats.retryDueCount}
            icon={AlertCircle}
            tone="yellow"
            loading={loading}
          />
          <StatCard
            label={t("audit.stat.retryScheduled")}
            value={stats.retryScheduledCount}
            icon={Clock3}
            tone="primary"
            loading={loading}
          />
        </div>
      )}

      {/* Filter */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative">
          <Filter className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-text-subtle" />
          <select
            value={filter || ""}
            onChange={(e) => setFilter(e.target.value || undefined)}
            className="h-10 rounded-lg border border-border-default bg-input-bg pl-9 pr-8 text-sm text-text transition-all shadow-xs hover:border-border-strong focus:border-transparent focus:outline-none focus:ring-2 focus:ring-ring"
          >
            <option value="">{t("audit.filter.all")}</option>
            <option value="auth.login">{t("audit.filter.login")}</option>
            <option value="factor">{t("audit.filter.factor")}</option>
            <option value="auth.register">{t("audit.filter.register")}</option>
            <option value="success">{t("audit.filter.success")}</option>
            <option value="failure">{t("audit.filter.failure")}</option>
          </select>
        </div>
        {pagination && (
          <span className="text-micro text-text-subtle">
            {t("audit.totalEvents", { n: pagination.total })}
          </span>
        )}
      </div>

      {/* Events list */}
      <Card padding="sm">
        {loading ? (
          <div className="space-y-3 p-4">
            {[1, 2, 3, 4, 5].map((i) => (
              <Skeleton key={i} className="h-14 w-full rounded-lg" />
            ))}
          </div>
        ) : events.length === 0 ? (
          <EmptyState
            icon={Inbox}
            title={t("audit.noEvents")}
            description={t("audit.noEventsDesc")}
          />
        ) : (
          <div className="divide-y divide-border-default">
            {events.map((event) => (
              <div
                key={event.id}
                className="flex items-center justify-between px-4 py-3.5 transition-colors hover:bg-surface-card-hover first:pt-3 last:pb-3"
              >
                <div className="flex items-center gap-3">
                  <div
                    className={cn(
                      "flex h-8 w-8 items-center justify-center rounded-lg",
                      event.outcome === "success"
                        ? "bg-accent-green-50 text-accent-green-600 dark:bg-accent-green-500/10 dark:text-accent-green-400"
                        : "bg-accent-red-50 text-accent-red-600 dark:bg-accent-red-500/10 dark:text-accent-red-400",
                    )}
                  >
                    {event.outcome === "success" ? (
                      <CheckCircle2 className="h-4 w-4" />
                    ) : (
                      <AlertCircle className="h-4 w-4" />
                    )}
                  </div>
                  <div>
                    <p className="text-sm font-medium text-text">
                      {event.eventType}
                    </p>
                    <p className="text-micro text-text-subtle">
                      {event.actor?.email || t("audit.anonymous")}
                      {event.reason ? ` · ${event.reason}` : ""}
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-3">
                  {event.txHash && (
                    <code className="max-w-[80px] truncate text-micro font-mono text-text-subtle">
                      {event.txHash.slice(0, 10)}…
                    </code>
                  )}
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
                  <span className="min-w-[60px] text-right text-micro text-text-subtle">
                    {formatTimeAgo(event.createdAt, t)}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      {/* Pagination */}
      {pagination && pagination.totalPages > 1 && (
        <div className="flex items-center justify-center gap-2">
          <Button
            variant="outline"
            size="sm"
            disabled={page <= 1}
            onClick={() => setPage(page - 1)}
          >
            <ChevronLeft className="h-4 w-4" />
          </Button>
          <div className="flex items-center gap-1">
            {Array.from(
              { length: Math.min(pagination.totalPages, 7) },
              (_, i) => {
                const p =
                  pagination.totalPages > 7
                    ? i === 0
                      ? 1
                      : i === 6
                        ? pagination.totalPages
                        : page - 1 + i - 1
                    : i + 1;
                if (p < 1 || p > pagination.totalPages) return null;
                return (
                  <button
                    key={p}
                    onClick={() => setPage(p)}
                    className={cn(
                      "flex h-8 w-8 items-center justify-center rounded-lg text-sm font-medium transition-colors",
                      p === page
                        ? "bg-gradient-to-b from-primary-500 to-primary-600 text-white shadow-sm"
                        : "text-text-muted hover:bg-surface-card-hover",
                    )}
                  >
                    {p}
                  </button>
                );
              },
            )}
          </div>
          <Button
            variant="outline"
            size="sm"
            disabled={page >= pagination.totalPages}
            onClick={() => setPage(page + 1)}
          >
            <ChevronRight className="h-4 w-4" />
          </Button>
        </div>
      )}
    </div>
  );
}
