import React, { forwardRef } from "react";
import { cn } from "../../lib/cn";

interface BaseInputProps {
  label?: string;
  error?: string;
  hint?: string;
}

interface InputProps
  extends BaseInputProps,
    React.InputHTMLAttributes<HTMLInputElement> {
  icon?: React.ComponentType<{ className?: string }>;
  trailingIcon?: React.ReactNode;
}

interface TextareaProps
  extends BaseInputProps,
    React.TextareaHTMLAttributes<HTMLTextAreaElement> {}

export const Input = forwardRef<HTMLInputElement, InputProps>(
  ({ label, error, hint, icon: Icon, trailingIcon, className, id, ...props }, ref) => {
    const inputId = id || label?.toLowerCase().replace(/\s+/g, "-");
    return (
      <div className="space-y-1.5">
        {label && (
          <label
            htmlFor={inputId}
            className="block text-caption font-medium text-text"
          >
            {label}
          </label>
        )}
        <div className="relative">
          {Icon && (
            <Icon className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-text-subtle" />
          )}
          <input
            ref={ref}
            id={inputId}
            className={cn(
              "w-full h-11 rounded-lg border bg-input-bg text-sm text-text transition-all duration-200",
              "placeholder:text-text-subtle disabled:cursor-not-allowed disabled:opacity-60",
              "focus:outline-none focus:ring-2 focus:ring-primary-400/60 focus:border-primary-400/60",
              "focus:shadow-[0_0_0_3px_rgba(99,102,241,0.12)] shadow-xs",
              Icon ? "pl-9" : "px-3.5",
              trailingIcon ? "pr-10" : Icon ? "pr-3.5" : "",
              error
                ? "border-accent-red-400 focus:ring-accent-red-400/50"
                : "border-border-default hover:border-border-strong",
              className,
            )}
            {...props}
          />
          {trailingIcon && (
            <div className="absolute right-2.5 top-1/2 -translate-y-1/2">
              {trailingIcon}
            </div>
          )}
        </div>
        {error && (
          <p className="text-caption text-accent-red-500 mt-1">{error}</p>
        )}
        {hint && !error && (
          <p className="text-caption text-text-subtle mt-1">{hint}</p>
        )}
      </div>
    );
  },
);
Input.displayName = "Input";

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaProps>(
  ({ label, error, hint, className, id, ...props }, ref) => {
    const inputId = id || label?.toLowerCase().replace(/\s+/g, "-");
    return (
      <div className="space-y-1.5">
        {label && (
          <label
            htmlFor={inputId}
            className="block text-caption font-medium text-text"
          >
            {label}
          </label>
        )}
        <textarea
          ref={ref}
          id={inputId}
          className={cn(
            "w-full rounded-lg border bg-input-bg px-3.5 py-2.5 text-sm text-text transition-all duration-200 resize-y min-h-[80px]",
            "placeholder:text-text-subtle disabled:cursor-not-allowed disabled:opacity-60",
            "focus:outline-none focus:ring-2 focus:ring-ring focus:border-transparent",
            "shadow-xs",
            error
              ? "border-accent-red-400 focus:ring-accent-red-400/50"
              : "border-border-default hover:border-border-strong",
            className,
          )}
          {...props}
        />
        {error && (
          <p className="text-caption text-accent-red-500 mt-1">{error}</p>
        )}
        {hint && !error && (
          <p className="text-caption text-text-subtle mt-1">{hint}</p>
        )}
      </div>
    );
  },
);
Textarea.displayName = "Textarea";
