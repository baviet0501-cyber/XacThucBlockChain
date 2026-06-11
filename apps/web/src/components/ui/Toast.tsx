import { useEffect, useState } from "react";
import { CheckCircle2, AlertCircle, Info, X } from "lucide-react";

export type ToastMessage = {
  id: number;
  kind: "success" | "error" | "info";
  text: string;
};

interface ToastProps {
  message: ToastMessage;
  onDismiss: (id: number) => void;
}

const icons = {
  success: <CheckCircle2 size={18} />,
  error: <AlertCircle size={18} />,
  info: <Info size={18} />
};

const styles = {
  success: "bg-success-light text-success border-success/20",
  error: "bg-danger-light text-danger border-danger/20",
  info: "bg-blue-50 text-primary border-primary/20"
};

export function Toast({ message, onDismiss }: ToastProps) {
  const [visible, setVisible] = useState(true);

  useEffect(() => {
    const timer = setTimeout(() => {
      setVisible(false);
      setTimeout(() => onDismiss(message.id), 300);
    }, 4000);
    return () => clearTimeout(timer);
  }, [message.id, onDismiss]);

  return (
    <div className={`flex items-center gap-3 px-4 py-3 rounded-lg border transition-all duration-300 ${styles[message.kind]} ${visible ? "opacity-100 translate-y-0" : "opacity-0 -translate-y-2"}`}>
      {icons[message.kind]}
      <span className="flex-1 text-sm font-medium">{message.text}</span>
      <button onClick={() => onDismiss(message.id)} className="p-1 hover:bg-black/5 rounded">
        <X size={16} />
      </button>
    </div>
  );
}

export function ToastContainer({ messages, onDismiss }: { messages: ToastMessage[]; onDismiss: (id: number) => void }) {
  if (messages.length === 0) return null;
  return (
    <div className="fixed top-4 right-4 z-50 flex flex-col gap-2 w-80">
      {messages.map(m => (
        <Toast key={m.id} message={m} onDismiss={onDismiss} />
      ))}
    </div>
  );
}
