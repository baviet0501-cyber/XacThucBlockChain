import React, { useEffect, useState } from "react";
import { Sidebar } from "./Sidebar";
import { Topbar } from "./Topbar";
import { Toast } from "../ui/Toast";
import type { PublicUser } from "@blockchain-mfa/shared";

interface ShellProps {
  children: React.ReactNode;
  user?: PublicUser | null;
  onLogout: () => void;
}

const COLLAPSE_KEY = "blockmfa-sidebar-collapsed";

export function Shell({ children, user, onLogout }: ShellProps) {
  const [collapsed, setCollapsed] = useState(() => {
    if (typeof window === "undefined") return false;
    return localStorage.getItem(COLLAPSE_KEY) === "true";
  });
  const [mobileOpen, setMobileOpen] = useState(false);

  useEffect(() => {
    localStorage.setItem(COLLAPSE_KEY, String(collapsed));
  }, [collapsed]);

  return (
    // Fixed-height app shell: the whole viewport is one h-screen flex row.
    // Sidebar + Topbar stay pinned; only <main> scrolls vertically. This
    // gives the classic "app" feel where chrome never moves while content
    // flows underneath.
    <div className="flex h-screen overflow-hidden bg-bg">
      <Sidebar
        collapsed={collapsed}
        mobileOpen={mobileOpen}
        onToggleCollapse={() => setCollapsed((c) => !c)}
        onCloseMobile={() => setMobileOpen(false)}
      />
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar
          user={user}
          onLogout={onLogout}
          onOpenMobile={() => setMobileOpen(true)}
        />
        <main className="flex-1 overflow-y-auto p-4 md:p-6 lg:p-10">
          <div className="mx-auto max-w-7xl">{children}</div>
        </main>
      </div>
      <Toast />
    </div>
  );
}
