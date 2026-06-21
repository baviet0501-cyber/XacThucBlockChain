import React from "react";
import { NavLink, useNavigate } from "react-router-dom";
import {
  LayoutDashboard,
  ShieldCheck,
  ScrollText,
  Fingerprint,
  KeyRound,
  UserPlus,
  LogIn,
  Rocket,
  ChevronLeft,
  X,
  Activity,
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
  /** Marker used by the show/hide logic for the Account group. */
  id: string;
  items: NavItem[];
}

const mainNav: NavItem[] = [
  { to: "/", labelKey: "nav.dashboard", icon: LayoutDashboard },
  { to: "/security", labelKey: "nav.security", icon: ShieldCheck },
  { to: "/audit", labelKey: "nav.audit", icon: ScrollText },
];

const authNav: NavItem[] = [
  { to: "/enroll", labelKey: "nav.enroll", icon: KeyRound },
  { to: "/zkpass", labelKey: "nav.zkpass", icon: Fingerprint },
];

const accountNav: NavItem[] = [
  { to: "/login", labelKey: "common.signIn", icon: LogIn },
  { to: "/register", labelKey: "common.createAccount", icon: UserPlus },
  { to: "/onboarding", labelKey: "nav.onboarding", icon: Rocket },
];

const groups: { auth: boolean; group: NavGroup }[] = [
  { auth: true, group: { id: "main", labelKey: "sidebar.main", items: mainNav } },
  { auth: true, group: { id: "authentication", labelKey: "sidebar.authentication", items: authNav } },
  { auth: false, group: { id: "account", labelKey: "sidebar.account", items: accountNav } },
];

export interface SidebarProps {
  collapsed: boolean;
  mobileOpen: boolean;
  isAuthenticated: boolean;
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
  return (
    <NavLink
      to={item.to}
      end={item.to === "/"}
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
  isAuthenticated,
  onToggleCollapse,
  onCloseMobile,
}: SidebarProps) {
  const navigate = useNavigate();
  const { t } = useI18n();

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
          "fixed inset-y-0 left-0 z-50 flex flex-col border-r border-border-default bg-sidebar-bg transition-[width,transform] duration-300 ease-in-out lg:static lg:translate-x-0",
          collapsed ? "w-[72px]" : "w-[260px]",
          mobileOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0",
        )}
      >
        {/* Header */}
        <div className="flex h-14 items-center justify-between border-b border-border-default px-4">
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
          {groups.map(({ auth, group }) => {
            // Hide the Account group when its visibility (auth) matches
            // the current auth state — i.e. hide login/register links once
            // logged in, and hide them for guests too (they have the
            // full-screen auth pages instead).
            if (auth === isAuthenticated && group.id === "account")
              return null;
            return (
              <div key={group.id}>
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
          {!collapsed && (
            <button
              onClick={() => navigate("/onboarding")}
              className="flex w-full items-center gap-2 rounded-lg border border-dashed border-border-strong px-3 py-2 text-xs font-medium text-text-muted transition-colors hover:border-primary-400 hover:text-primary-600"
            >
              <Activity className="h-3.5 w-3.5" />
              {t("sidebar.takeTour")}
            </button>
          )}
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
