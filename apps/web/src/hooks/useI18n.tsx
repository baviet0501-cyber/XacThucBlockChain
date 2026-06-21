import { createContext, useCallback, useContext, useEffect, useState } from "react";
import type { ReactNode } from "react";
import { en, type Dict, type LocaleKey } from "../i18n/en";
import { vi } from "../i18n/vi";

export type Locale = "en" | "vi";
const STORAGE_KEY = "blockmfa-locale";
const DICTS: Record<Locale, Dict> = { en, vi };

export interface I18nContextValue {
  locale: Locale;
  setLocale: (next: Locale) => void;
  toggleLocale: () => void;
  /** Translate a key, with optional {placeholder} interpolation. */
  t: (key: LocaleKey, vars?: Record<string, string | number>) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

/** Resolve the initial locale from storage or browser preference. */
export function getInitialLocale(): Locale {
  if (typeof window === "undefined") return "en";
  const stored = localStorage.getItem(STORAGE_KEY) as Locale | null;
  if (stored === "en" || stored === "vi") return stored;
  // Default to Vietnamese for vi-* browsers, else English.
  return navigator.language.toLowerCase().startsWith("vi") ? "vi" : "en";
}

/** Translate a key using a locale + optional interpolation. Pure helper. */
function translate(
  locale: Locale,
  key: LocaleKey,
  vars?: Record<string, string | number>,
): string {
  let str: string = DICTS[locale][key] ?? en[key] ?? key;
  if (vars) {
    for (const [k, v] of Object.entries(vars)) {
      str = str.replace(new RegExp(`\\{${k}\\}`, "g"), String(v));
    }
  }
  return str;
}

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(() => getInitialLocale());

  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    localStorage.setItem(STORAGE_KEY, next);
    document.documentElement.lang = next;
  }, []);

  const toggleLocale = useCallback(() => {
    setLocale(locale === "vi" ? "en" : "vi");
  }, [locale, setLocale]);

  // Keep <html lang> + cross-tab in sync, mirroring useTheme.
  useEffect(() => {
    document.documentElement.lang = locale;
    const onStorage = (e: StorageEvent) => {
      if (e.key === STORAGE_KEY && (e.newValue === "en" || e.newValue === "vi")) {
        setLocaleState(e.newValue);
        document.documentElement.lang = e.newValue;
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, [locale]);

  const t = useCallback(
    (key: LocaleKey, vars?: Record<string, string | number>) =>
      translate(locale, key, vars),
    [locale],
  );

  return (
    <I18nContext.Provider value={{ locale, setLocale, toggleLocale, t }}>
      {children}
    </I18nContext.Provider>
  );
}

/** Access the active locale + translator. Must be used within <I18nProvider>. */
export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error("useI18n must be used within an I18nProvider");
  }
  return ctx;
}

/** Bare translate without React context — for anti-flash / non-component code. */
export function translateNow(locale: Locale, key: LocaleKey): string {
  return DICTS[locale][key] ?? en[key] ?? key;
}
