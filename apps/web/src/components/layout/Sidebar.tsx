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

interface NavItem {
  to: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

interface NavGroup {
  label: string;
  items: NavItem[];
}

const mainNav: NavItem[] = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard },
  { to: "/security", label: "Security", icon: ShieldCheck },
  { to: "/audit", label: "Audit Trail", icon: ScrollText },
];

const authNav: NavItem[] = [
  { to: "/enroll", label: "Enroll MFA", icon: KeyRound },
  { to: "/zkpass", label: "ZKPass", icon: Fingerprint },
];

const accountNav: NavItem[] = [
  { to: "/login", label: "Login", icon: LogIn },
  { to: "/register", label: "Register", icon: UserPlus },
  { to: "/onboarding", label: "Onboarding", icon: Rocket },
];

const groups: { auth: boolean; group: NavGroup }[] = [
  { auth: true, group: { label: "Main", items: mainNav } },
  { auth: true, group: { label: "Authentication", items: authNav } },
  { auth: false, group: { label: "Account", items: accountNav } },
];

export interface SidebarProps {
  collapsed: boolean;
  mobileOpen: boolean;
  isAuthenticated: boolean;
  onToggleCollapse: () => void;
  onCloseMobile: () => void;
}

function Logo({ collapsed }: { collapsed: boolean }) {
  return (
    <div className="flex items-center gap-3 overflow-hidden">
      <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-primary-500 to-accent-purple-600 shadow-sm shadow-primary-500/20">
        <ShieldCheck className="h-4 w-4 text-white" />
      </div>
      {!collapsed && (
        <div className="min-w-0">
          <h1 className="truncate text-sm font-bold leading-tight text-gradient">
            BlockMFA
          </h1>
          <p className="truncate text-micro text-text-subtle">
            Auth Suite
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
  const Icon = item.icon;
  return (
    <NavLink
      to={item.to}
      end={item.to === "/"}
      onClick={onCloseMobile}
      title={collapsed ? item.label : undefined}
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
          {!collapsed && <span className="truncate">{item.label}</span>}
        </>
      )}
    </NavLink>
  );
}

function SystemStatus({ collapsed }: { collapsed: boolean }) {
  const { health } = useHealth();
  const ok = health?.status === "ok";
  return (
    <div
      className={cn(
        "flex items-center gap-2 rounded-lg border border-border-default bg-surface-card-hover px-3 py-2",
        collapsed && "justify-center",
      )}
      title={ok ? "All systems operational" : "System degraded"}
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
          {ok ? "Systems operational" : "Degraded"}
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
            aria-label="Close menu"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Nav */}
        <nav className="flex-1 space-y-6 overflow-y-auto px-3 py-4">
          {groups.map(({ auth, group }) => {
            if (auth === isAuthenticated && group.label === "Account")
              return null;
            return (
              <div key={group.label}>
                {!collapsed && (
                  <p className="mb-2 px-3 text-micro font-semibold uppercase tracking-widest text-text-subtle">
                    {group.label}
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
              Take the tour
            </button>
          )}
          <button
            onClick={onToggleCollapse}
            className="hidden w-full items-center justify-center rounded-lg p-1.5 text-text-subtle transition-colors hover:bg-surface-card-hover hover:text-text lg:flex"
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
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
