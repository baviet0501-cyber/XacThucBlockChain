import { useState, useCallback } from "react";
import type { ToastMessage } from "../components/ui/Toast";

let nextId = 1;

export function useToast() {
  const [messages, setMessages] = useState<ToastMessage[]>([]);

  const addToast = useCallback((kind: ToastMessage["kind"], text: string) => {
    setMessages(prev => [...prev, { id: nextId++, kind, text }]);
  }, []);

  const dismiss = useCallback((id: number) => {
    setMessages(prev => prev.filter(m => m.id !== id));
  }, []);

  return { messages, addToast, dismiss };
}
