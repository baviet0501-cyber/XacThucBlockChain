import { type ReactNode } from "react";
import { ToastContainer } from "../ui/Toast";
import type { ToastMessage } from "../ui/Toast";

interface ShellProps {
  sidebar: ReactNode;
  topbar: ReactNode;
  children: ReactNode;
  toasts: ToastMessage[];
  onDismissToast: (id: number) => void;
}

export function Shell({ sidebar, topbar, children, toasts, onDismissToast }: ShellProps) {
  return (
    <div className="grid grid-cols-[292px_minmax(0,1fr)] min-h-screen max-lg:grid-cols-1">
      {sidebar}
      <main className="min-w-0 p-7 max-md:p-5">
        {topbar}
        {children}
      </main>
      <ToastContainer messages={toasts} onDismiss={onDismissToast} />
    </div>
  );
}
