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
import { useTheme } from "../../hooks/useTheme";
import { cn } from "../../lib/cn";

interface TopbarProps {
  user?: PublicUser | null;
  onLogout: () => void;
  onOpenMobile: () => void;
}

const titleMap: Record<string, string> = {
  "/": "Dashboard",
  "/login": "Sign In",
  "/register": "Create Account",
  "/enroll": "Enroll MFA",
  "/security": "Security",
  "/audit": "Audit Trail",
  "/zkpass": "ZKPass",
  "/onboarding": "Getting Started",
};

function ThemeToggle() {
  const { isDark, toggleTheme } = useTheme();
  return (
    <button
      onClick={toggleTheme}
      className="flex h-8 w-8 items-center justify-center rounded-lg text-text-subtle transition-colors hover:bg-surface-card-hover hover:text-text"
      aria-label={isDark ? "Switch to light mode" : "Switch to dark mode"}
      title={isDark ? "Light mode" : "Dark mode"}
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
  const title = titleMap[location.pathname] || "BlockMFA";

  return (
    <header
      className={cn(
        "sticky top-0 z-30 flex h-14 items-center justify-between gap-4 border-b border-border-default px-4 backdrop-blur-xl md:px-6",
      )}
      style={{ backgroundColor: "var(--topbar-bg)" }}
    >
      {/* Left */}
      <div className="flex items-center gap-3">
        <button
          onClick={onOpenMobile}
          className="rounded-md p-1.5 text-text-subtle hover:bg-surface-card-hover hover:text-text lg:hidden"
          aria-label="Open menu"
        >
          <Menu className="h-5 w-5" />
        </button>
        <h2 className="text-sm font-semibold tracking-tight text-text md:text-base">
          {title}
        </h2>
      </div>

      {/* Right */}
      <div className="flex items-center gap-2">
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
                    {user.displayName || "User"}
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
              Security
            </DropdownItem>
            <DropdownItem
              icon={LogOut}
              onClick={onLogout}
              danger
            >
              Sign out
            </DropdownItem>
          </Dropdown>
        ) : (
          <button
            onClick={() => navigate("/login")}
            className="rounded-lg px-3 py-1.5 text-sm font-medium text-text-muted transition-colors hover:bg-surface-card-hover hover:text-text"
          >
            Sign in
          </button>
        )}
      </div>
    </header>
  );
}
