import React from "react";
import { useLocation, useNavigate } from "react-router-dom";
import {
  Menu,
  Sun,
  Moon,
  LogOut,
  Settings,
  ChevronDown,
} from "lucide-react";
import type { PublicUser } from "@blockchain-mfa/shared";
import { Avatar } from "../ui/Avatar";
import {
  Dropdown,
  DropdownItem,
  DropdownLabel,
  DropdownSeparator,
} from "../ui/Dropdown";
import { LocaleToggle } from "../ui/LocaleToggle";
import { useTheme } from "../../hooks/useTheme";
import { useI18n } from "../../hooks/useI18n";
import type { LocaleKey } from "../../i18n/en";
import { cn } from "../../lib/cn";

interface TopbarProps {
  user?: PublicUser | null;
  onLogout: () => void;
  onOpenMobile: () => void;
}

const titleMap: Record<string, LocaleKey> = {
  "/": "nav.dashboard",
  "/login": "nav.signIn",
  "/register": "common.createAccount",
  "/enroll": "nav.enroll",
  "/enroll/totp": "nav.enrollTotp",
  "/enroll/wallet-mfa": "nav.walletMfa",
  "/wallet-mfa": "nav.walletMfa",
  "/enroll/zkpass": "nav.enrollZkpass",
  "/enroll/zkauth": "nav.enrollZkauth",
  "/security": "nav.security",
  "/audit": "nav.audit",
  "/zkpass": "nav.enrollZkpass",
  "/onboarding": "nav.onboarding",
};

function ThemeToggle() {
  const { isDark, toggleTheme } = useTheme();
  const { t } = useI18n();
  return (
    <button
      onClick={toggleTheme}
      className="flex h-8 w-8 items-center justify-center rounded-lg text-text-subtle transition-colors hover:bg-surface-card-hover hover:text-text"
      aria-label={isDark ? t("theme.light") : t("theme.dark")}
      title={isDark ? t("theme.light") : t("theme.dark")}
    >
      {isDark ? (
        <Sun className="h-[16px] w-[16px]" />
      ) : (
        <Moon className="h-[16px] w-[16px]" />
      )}
    </button>
  );
}

export function Topbar({ user, onLogout, onOpenMobile }: TopbarProps) {
  const location = useLocation();
  const navigate = useNavigate();
  const { t } = useI18n();
  const titleKey = titleMap[location.pathname] || "common.appName";

  return (
    <header
      className={cn(
        "z-30 flex h-14 shrink-0 items-center justify-between gap-4 border-b border-border-default px-4 backdrop-blur-xl md:px-6",
      )}
      style={{ backgroundColor: "var(--topbar-bg)" }}
    >
      {/* Left */}
      <div className="flex items-center gap-3">
        <button
          onClick={onOpenMobile}
          className="rounded-md p-1.5 text-text-subtle hover:bg-surface-card-hover hover:text-text lg:hidden"
          aria-label={t("ui.openMenu")}
        >
          <Menu className="h-5 w-5" />
        </button>
        <h2 className="text-sm font-semibold tracking-tight text-text md:text-base">
          {t(titleKey)}
        </h2>
      </div>

      {/* Right */}
      <div className="flex items-center gap-2">
        <LocaleToggle />
        <ThemeToggle />

        {user ? (
          <Dropdown
            trigger={
              <button className="flex items-center gap-2 rounded-lg py-1 pl-1 pr-2 transition-colors hover:bg-surface-card-hover">
                <Avatar
                  name={user.displayName || user.email}
                  size="sm"
                  online
                />
                <div className="hidden text-left leading-tight md:block">
                  <p className="max-w-[140px] truncate text-sm font-medium text-text">
                    {user.displayName || t("common.user")}
                  </p>
                  <p className="max-w-[140px] truncate text-micro text-text-subtle">
                    {user.email}
                  </p>
                </div>
                <ChevronDown className="hidden h-3.5 w-3.5 text-text-subtle md:block" />
              </button>
            }
          >
            <DropdownLabel>{user.email}</DropdownLabel>
            <DropdownSeparator />
            <DropdownItem
              icon={Settings}
              onClick={() => navigate("/security")}
            >
              {t("nav.security")}
            </DropdownItem>
            <DropdownItem
              icon={LogOut}
              onClick={onLogout}
              danger
            >
              {t("common.signOut")}
            </DropdownItem>
          </Dropdown>
        ) : (
          // Guests land on full-screen /login; the in-app "Sign in" button
          // is removed so the Topbar stays clean for unauthenticated views.
          null
        )}
      </div>
    </header>
  );
}
