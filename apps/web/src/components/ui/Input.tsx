import { type InputHTMLAttributes, forwardRef } from "react";

interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  label?: string;
  error?: string;
}

export const Input = forwardRef<HTMLInputElement, InputProps>(
  ({ label, error, className = "", ...props }, ref) => {
    return (
      <label className="grid gap-1.5 min-w-0">
        {label && <span className="text-sm font-semibold text-text-muted">{label}</span>}
        <input
          ref={ref}
          className={`w-full h-10 px-3 border rounded-lg bg-surface text-text outline-none transition-all
            ${error ? "border-danger" : "border-border"}
            focus:ring-2 focus:ring-primary/20 focus:border-primary
            ${className}`}
          {...props}
        />
        {error && <span className="text-xs text-danger">{error}</span>}
      </label>
    );
  }
);

Input.displayName = "Input";
