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
import { factorApi } from "../api";
import type { FactorInfo } from "@blockchain-mfa/shared";
import { useI18n } from "../hooks/useI18n";
import type { LocaleKey } from "../i18n/en";
import { cn } from "../lib/cn";

export function SecurityPage() {
  const navigate = useNavigate();
  const { t } = useI18n();
  const [factors, setFactors] = useState<FactorInfo[]>([]);
  const [loading, setLoading] = useState(true);
  const [revoking, setRevoking] = useState<string | null>(null);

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

  const activeCount = factors.filter((f) => f.status === "active").length;

  return (
    <div className="space-y-8 animate-fade-in">
      {/* Header */}
      <div>
        <h1 className="text-title text-text">{t("security.title")}</h1>
        <p className="mt-1 text-sm text-text-muted">{t("security.subtitle")}</p>
      </div>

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
                        variant={
                          f.status === "active"
                            ? "success"
                            : f.status === "pending"
                              ? "warning"
                              : "danger"
                        }
                        dot
                        size="sm"
                      >
                        {f.status === "active"
                          ? t("security.statusActive")
                          : f.status === "pending"
                            ? t("security.statusPending")
                            : f.status}
                      </Badge>
                    </div>
                    <p className="mt-0.5 text-caption text-text-muted">
                      {t(getFactorDescKey(f.type))}
                    </p>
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
