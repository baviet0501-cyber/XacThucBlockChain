import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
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
import { auditApi, factorApi } from "../api";
import type { FactorInfo, AuditEventResponse } from "@blockchain-mfa/shared";
import { cn } from "../lib/cn";

interface DashboardProps {
  userEmail?: string;
  userName?: string;
}

function getGreeting(): string {
  const h = new Date().getHours();
  if (h < 12) return "Good morning";
  if (h < 18) return "Good afternoon";
  return "Good evening";
}

function formatTimeAgo(dateStr: string): string {
  const diff = Date.now() - new Date(dateStr).getTime();
  const mins = Math.floor(diff / 60_000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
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
  const [factors, setFactors] = useState<FactorInfo[]>([]);
  const [recentEvents, setRecentEvents] = useState<AuditEventResponse[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function fetch() {
      try {
        const [factorData, eventData] = await Promise.all([
          factorApi.list(),
          auditApi.events({ page: 1, limit: 5 }),
        ]);
        setFactors(factorData.factors);
        setRecentEvents(eventData.events);
      } catch {
        // ignore
      } finally {
        setLoading(false);
      }
    }
    fetch();
  }, []);

  const activeFactors = factors.filter((f) => f.status === "active");
  const successCount = recentEvents.filter(
    (e) => e.outcome === "success",
  ).length;

  return (
    <div className="space-y-8 animate-fade-in">
      {/* Welcome header */}
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-title text-text">
            {getGreeting()}{userName ? `, ${userName}` : ""}
          </h1>
          <p className="mt-1 text-sm text-text-muted">
            {userEmail
              ? "Here's your authentication overview"
              : "Manage your authentication factors and security settings"}
          </p>
        </div>
      </div>

      {/* Quick actions */}
      <div className="flex flex-wrap gap-2">
        <Button
          variant="subtle"
          size="sm"
          onClick={() => navigate("/enroll")}
        >
          <KeyRound className="h-3.5 w-3.5" />
          Enroll MFA
        </Button>
        <Button
          variant="subtle"
          size="sm"
          onClick={() => navigate("/audit")}
        >
          <ScrollText className="h-3.5 w-3.5" />
          View Audit
        </Button>
        <Button
          variant="subtle"
          size="sm"
          onClick={() => navigate("/security")}
        >
          <ShieldCheck className="h-3.5 w-3.5" />
          Security
        </Button>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          label="Active factors"
          value={loading ? "—" : activeFactors.length}
          icon={ShieldCheck}
          tone="primary"
          loading={loading}
        />
        <StatCard
          label="Total factors"
          value={loading ? "—" : factors.length}
          icon={Fingerprint}
          tone="purple"
          loading={loading}
        />
        <StatCard
          label="Recent success"
          value={loading ? "—" : successCount}
          icon={CheckCircle2}
          tone="green"
          loading={loading}
        />
        <StatCard
          label="Recent events"
          value={loading ? "—" : recentEvents.length}
          icon={Activity}
          tone="yellow"
          loading={loading}
        />
      </div>

      {/* Two-column: Factors + Events */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Factors */}
        <Card>
          <CardHeader>
            <CardTitle>Authentication factors</CardTitle>
            <Button
              size="sm"
              variant="secondary"
              onClick={() => navigate("/enroll")}
            >
              <Plus className="h-3.5 w-3.5" />
              Add
            </Button>
          </CardHeader>

          {loading ? (
            <div className="space-y-3">
              {[1, 2, 3].map((i) => (
                <Skeleton key={i} className="h-14 w-full rounded-lg" />
              ))}
            </div>
          ) : factors.length === 0 ? (
            <EmptyState
              icon={ShieldCheck}
              title="No factors configured"
              description="Add an authentication factor to secure your account."
              action={
                <Button size="sm" onClick={() => navigate("/enroll")}>
                  <Plus className="h-3.5 w-3.5" />
                  Enroll factor
                </Button>
              }
            />
          ) : (
            <div className="space-y-2 stagger-children">
              {factors.map((f) => (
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
                    variant={
                      f.status === "active"
                        ? "success"
                        : f.status === "pending"
                          ? "warning"
                          : "danger"
                    }
                    dot
                  >
                    {f.status}
                  </Badge>
                </div>
              ))}
            </div>
          )}
        </Card>

        {/* Recent Audit Events */}
        <Card>
          <CardHeader>
            <CardTitle>Recent activity</CardTitle>
            <button
              onClick={() => navigate("/audit")}
              className="flex items-center gap-1 text-micro font-semibold text-primary-600 hover:text-primary-700 dark:text-primary-400"
            >
              View all <ArrowRight className="h-3 w-3" />
            </button>
          </CardHeader>

          {loading ? (
            <div className="space-y-3">
              {[1, 2, 3].map((i) => (
                <Skeleton key={i} className="h-12 w-full rounded-lg" />
              ))}
            </div>
          ) : recentEvents.length === 0 ? (
            <EmptyState
              icon={Clock}
              title="No events yet"
              description="Authentication events will appear here."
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
                        {event.actor?.email || "anonymous"}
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
                      {formatTimeAgo(event.createdAt)}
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
