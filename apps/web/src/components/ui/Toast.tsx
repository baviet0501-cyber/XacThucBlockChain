import React, { useState, useEffect, useCallback, useRef } from "react";
import { CheckCircle2, XCircle, Info, X } from "lucide-react";
import { cn } from "../../lib/cn";

type ToastType = "success" | "error" | "info";

interface ToastItem {
  id: string;
  message: string;
  type: ToastType;
}

let addToastFn: ((message: string, type?: ToastType) => void) | null = null;

export function toast(message: string, type: ToastType = "info") {
  addToastFn?.(message, type);
}

const TOAST_DURATION = 4000;

export function Toast() {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const timersRef = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map());

  const addToast = useCallback((message: string, type: ToastType = "info") => {
    const id = Math.random().toString(36).slice(2);
    setToasts((prev) => [...prev.slice(-2), { id, message, type }]);
    const timer = setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
      timersRef.current.delete(id);
    }, TOAST_DURATION);
    timersRef.current.set(id, timer);
  }, []);

  useEffect(() => {
    addToastFn = addToast;
    return () => {
      addToastFn = null;
      timersRef.current.forEach((t) => clearTimeout(t));
    };
  }, [addToast]);

  const dismiss = (id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
    const timer = timersRef.current.get(id);
    if (timer) {
      clearTimeout(timer);
      timersRef.current.delete(id);
    }
  };

  const icons: Record<ToastType, React.ReactNode> = {
    success: <CheckCircle2 className="h-4 w-4 text-accent-green-500" />,
    error: <XCircle className="h-4 w-4 text-accent-red-500" />,
    info: <Info className="h-4 w-4 text-primary-500" />,
  };

  const bgMap: Record<ToastType, string> = {
    success:
      "border-accent-green-200 bg-accent-green-50 dark:border-accent-green-500/20 dark:bg-accent-green-500/10",
    error:
      "border-accent-red-200 bg-accent-red-50 dark:border-accent-red-500/20 dark:bg-accent-red-500/10",
    info:
      "border-primary-200 bg-primary-50 dark:border-primary-500/20 dark:bg-primary-500/10",
  };

  return (
    <div className="pointer-events-none fixed bottom-4 right-4 z-[100] flex flex-col gap-2">
      {toasts.map((t) => (
        <div
          key={t.id}
          onClick={() => dismiss(t.id)}
          className={cn(
            "pointer-events-auto flex items-center gap-3 rounded-xl border px-4 py-3 shadow-lg cursor-pointer animate-fade-in min-w-[280px] max-w-[380px]",
            bgMap[t.type],
          )}
        >
          {icons[t.type]}
          <p className="flex-1 text-sm font-medium text-text">{t.message}</p>
          <button
            className="shrink-0 text-text-subtle hover:text-text transition-colors"
            onClick={(e) => {
              e.stopPropagation();
              dismiss(t.id);
            }}
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ))}
    </div>
  );
}
