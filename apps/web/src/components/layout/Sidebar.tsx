import React from "react";
import { NavLink, useNavigate } from "react-router-dom";
import {
  LayoutDashboard,
  ShieldCheck,
  ScrollText,
  Fingerprint,
  KeyRound,
  ChevronLeft,
  X,
  Smartphone,
  Rocket,
} from "lucide-react";
import { cn } from "../../lib/cn";
import { useHealth } from "../../hooks/useHealth";
import { useI18n } from "../../hooks/useI18n";
import type { LocaleKey } from "../../i18n/en";

interface NavItem {
  to: string;
  /** Locale dictionary key for the label. */
  labelKey: LocaleKey;
  icon: React.ComponentType<{ className?: string }>;
}

interface NavGroup {
  /** Locale dictionary key for the group heading. */
  labelKey: LocaleKey;
  items: NavItem[];
}

const mainNav: NavItem[] = [
  { to: "/", labelKey: "nav.dashboard", icon: LayoutDashboard },
  { to: "/security", labelKey: "nav.security", icon: ShieldCheck },
  { to: "/audit", labelKey: "nav.audit", icon: ScrollText },
];

// Each factor type gets its own enroll route under /enroll/* so users can
// bookmark or deep-link a specific enrollment flow.
const enrollNav: NavItem[] = [
  { to: "/enroll/totp", labelKey: "nav.enrollTotp", icon: Smartphone },
  { to: "/enroll/zkpass", labelKey: "nav.enrollZkpass", icon: Fingerprint },
  { to: "/enroll/zkauth", labelKey: "nav.enrollZkauth", icon: KeyRound },
];

const groups: NavGroup[] = [
  { labelKey: "sidebar.main", items: mainNav },
  { labelKey: "sidebar.enrollFactors", items: enrollNav },
];

export interface SidebarProps {
  collapsed: boolean;
  mobileOpen: boolean;
  onToggleCollapse: () => void;
  onCloseMobile: () => void;
}

function Logo({ collapsed }: { collapsed: boolean }) {
  const { t } = useI18n();
  return (
    <div className="flex items-center gap-3 overflow-hidden">
      <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-primary-500 to-accent-purple-600 shadow-sm shadow-primary-500/20">
        <ShieldCheck className="h-4 w-4 text-white" />
      </div>
      {!collapsed && (
        <div className="min-w-0">
          <h1 className="truncate text-sm font-bold leading-tight text-gradient">
            {t("common.appName")}
          </h1>
          <p className="truncate text-micro text-text-subtle">
            {t("common.appTagline")}
          </p>
        </div>
      )}
    </div>
  );
}

function NavButton({
  item,
  collapsed,
  onCloseMobile,
}: {
  item: NavItem;
  collapsed: boolean;
  onCloseMobile: () => void;
}) {
  const { t } = useI18n();
  const Icon = item.icon;
  const label = t(item.labelKey);
  // Exact-match the home route; everything else (including /enroll/*)
  // uses prefix matching so the active link tracks nested routes.
  const isHome = item.to === "/";
  return (
    <NavLink
      to={item.to}
      end={isHome}
      onClick={onCloseMobile}
      title={collapsed ? label : undefined}
      className={({ isActive }) =>
        cn(
          "group relative flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-all duration-150",
          collapsed && "justify-center",
          isActive
            ? "bg-primary-100 text-primary-800 shadow-sm dark:bg-primary-500/20 dark:text-primary-200"
            : "text-text-muted hover:bg-surface-card-hover hover:text-text",
        )
      }
    >
      {({ isActive }) => (
        <>
          {isActive && (
            <span className="absolute left-0 top-1/2 h-6 w-[3px] -translate-y-1/2 rounded-r-full bg-primary-500" />
          )}
          <Icon
            className={cn(
              "h-[18px] w-[18px] shrink-0",
              isActive && "text-primary-600 dark:text-primary-400",
            )}
          />
          {!collapsed && <span className="truncate">{label}</span>}
        </>
      )}
    </NavLink>
  );
}

function SystemStatus({ collapsed }: { collapsed: boolean }) {
  const { health } = useHealth();
  const { t } = useI18n();
  const ok = health?.status === "ok";
  return (
    <div
      className={cn(
        "flex items-center gap-2 rounded-lg border border-border-default bg-surface-card-hover px-3 py-2",
        collapsed && "justify-center",
      )}
      title={ok ? t("sidebar.systemsOperational") : t("sidebar.degraded")}
    >
      <span className="relative flex h-2 w-2">
        <span
          className={cn(
            "absolute inline-flex h-full w-full animate-ping rounded-full opacity-75",
            ok ? "bg-accent-green-400" : "bg-accent-yellow-400",
          )}
        />
        <span
          className={cn(
            "relative inline-flex h-2 w-2 rounded-full",
            ok ? "bg-accent-green-500" : "bg-accent-yellow-500",
          )}
        />
      </span>
      {!collapsed && (
        <span className="text-micro font-medium text-text-muted">
          {ok ? t("sidebar.systemsOperational") : t("sidebar.degraded")}
        </span>
      )}
    </div>
  );
}

export function Sidebar({
  collapsed,
  mobileOpen,
  onToggleCollapse,
  onCloseMobile,
}: SidebarProps) {
  const { t } = useI18n();
  const navigate = useNavigate();

  return (
    <>
      {/* Mobile overlay */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/40 backdrop-blur-sm lg:hidden"
          onClick={onCloseMobile}
        />
      )}

      <aside
        className={cn(
          // The sidebar lives inside Shell's h-screen flex column: it occupies
          // the full viewport height and stays put while <main> scrolls
          // independently.
          "flex h-full shrink-0 flex-col border-r border-border-default bg-sidebar-bg transition-[width,transform] duration-300 ease-in-out lg:static lg:translate-x-0",
          collapsed ? "w-[72px]" : "w-[260px]",
          // Mobile: slide over content as an overlay drawer.
          "fixed inset-y-0 left-0 z-50 lg:static",
          mobileOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0",
        )}
      >
        {/* Header */}
        <div className="flex h-14 shrink-0 items-center justify-between border-b border-border-default px-4">
          <Logo collapsed={collapsed} />
          <button
            onClick={onCloseMobile}
            className="rounded-md p-1.5 text-text-subtle hover:bg-surface-card-hover hover:text-text lg:hidden"
            aria-label={t("ui.closeMenu")}
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Nav */}
        <nav className="flex-1 space-y-6 overflow-y-auto px-3 py-4">
          {groups.map((group) => {
            return (
              <div key={group.labelKey}>
                {!collapsed && (
                  <p className="mb-2 px-3 text-micro font-semibold uppercase tracking-widest text-text-subtle">
                    {t(group.labelKey)}
                  </p>
                )}
                <div className="space-y-0.5">
                  {group.items.map((item) => (
                    <NavButton
                      key={item.to}
                      item={item}
                      collapsed={collapsed}
                      onCloseMobile={onCloseMobile}
                    />
                  ))}
                </div>
              </div>
            );
          })}
        </nav>

        {/* Footer */}
        <div className="space-y-2 border-t border-border-default p-3">
          <SystemStatus collapsed={collapsed} />
          <button
            onClick={() => {
              navigate("/onboarding");
              onCloseMobile();
            }}
            title={collapsed ? t("sidebar.takeTour") : undefined}
            className={cn(
              "flex w-full items-center gap-2 rounded-lg border border-border-default bg-surface-card-hover px-3 py-2 text-sm font-medium text-text-muted transition-colors hover:bg-surface-card-active hover:text-text",
              collapsed && "justify-center",
            )}
          >
            <Rocket className="h-4 w-4 shrink-0 text-primary-500" />
            {!collapsed && <span className="truncate">{t("sidebar.takeTour")}</span>}
          </button>
          <button
            onClick={onToggleCollapse}
            className="hidden w-full items-center justify-center rounded-lg p-1.5 text-text-subtle transition-colors hover:bg-surface-card-hover hover:text-text lg:flex"
            aria-label={collapsed ? t("ui.expandSidebar") : t("ui.collapseSidebar")}
          >
            <ChevronLeft
              className={cn(
                "h-4 w-4 transition-transform",
                collapsed && "rotate-180",
              )}
            />
          </button>
        </div>
      </aside>
    </>
  );
}
