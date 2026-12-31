import React, { createContext, useCallback, useContext, useMemo, useState } from "react";
import type { Locale } from "../types/opensplit";
import { ZH_CN } from "./translations";

interface I18nContextValue {
  locale: Locale;
  setLocale: (next: Locale) => void;
  t: (key: string, ...args: Array<string | number>) => string;
}

const I18nContext = createContext<I18nContextValue>({
  locale: "zh",
  setLocale: () => {},
  t: (key) => key,
});

function formatPrintf(template: string, args: Array<string | number>): string {
  if (args.length === 0) return template;
  let argIdx = 0;
  return template.replace(/%(%|s|d)/g, (match, spec: string) => {
    if (spec === "%") return "%";
    if (argIdx >= args.length) return match;
    const val = args[argIdx++];
    return spec === "d" ? String(Math.round(Number(val) || 0)) : String(val);
  });
}

function detectInitialLocale(hint?: string): Locale {
  try {
    const saved = localStorage.getItem("opensplit_ui_locale");
    if (saved === "zh" || saved === "en") return saved;
  } catch {
    // Ignore storage access errors
  }
  const candidate = (
    hint ||
    document.documentElement.lang ||
    navigator.language ||
    "zh"
  ).toLowerCase();
  if (candidate.startsWith("zh")) return "zh";
  return "en";
}

export function I18nProvider({
  initialLang,
  children,
}: {
  initialLang?: string;
  children: React.ReactNode;
}) {
  const [locale, setLocaleState] = useState<Locale>(() =>
    detectInitialLocale(initialLang),
  );

  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    try {
      localStorage.setItem("opensplit_ui_locale", next);
    } catch {
      // Ignore storage access errors
    }
  }, []);

  const t = useCallback(
    (key: string, ...args: Array<string | number>) => {
      const template = locale === "zh" ? (ZH_CN[key] ?? key) : key;
      return formatPrintf(template, args);
    },
    [locale],
  );

  const value = useMemo(() => ({ locale, setLocale, t }), [locale, setLocale, t]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}
