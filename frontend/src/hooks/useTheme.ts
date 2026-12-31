import { useCallback, useEffect, useState } from "react";
import type { ThemeMode } from "../types/opensplit";

function readSystemOrLuciDark(initialDark?: boolean): boolean {
  const root = document.documentElement;
  if (root.getAttribute("data-darkmode") === "true") return true;
  if (root.getAttribute("data-darkmode") === "false") return false;
  if (root.classList.contains("dark") || root.getAttribute("data-theme") === "dark") {
    return true;
  }
  if (typeof initialDark === "boolean") return initialDark;
  if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
    return window.matchMedia("(prefers-color-scheme: dark)").matches;
  }
  return false;
}

export function useTheme(initialDark?: boolean) {
  const [mode, setModeState] = useState<ThemeMode>(() => {
    try {
      const stored = localStorage.getItem("opensplit_ui_theme");
      if (stored === "auto" || stored === "light" || stored === "dark") {
        return stored;
      }
    } catch {
      // Ignore
    }
    return "auto";
  });

  const [systemDark, setSystemDark] = useState<boolean>(() =>
    readSystemOrLuciDark(initialDark),
  );

  useEffect(() => {
    const mq =
      typeof window !== "undefined" && typeof window.matchMedia === "function"
        ? window.matchMedia("(prefers-color-scheme: dark)")
        : null;

    const update = () => setSystemDark(readSystemOrLuciDark(initialDark));

    mq?.addEventListener("change", update);
    const observer = new MutationObserver(update);
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-darkmode", "data-theme", "class"],
    });

    return () => {
      mq?.removeEventListener("change", update);
      observer.disconnect();
    };
  }, [initialDark]);

  const setMode = useCallback((next: ThemeMode) => {
    setModeState(next);
    try {
      localStorage.setItem("opensplit_ui_theme", next);
    } catch {
      // Ignore
    }
  }, []);

  const resolvedTheme: "light" | "dark" =
    mode === "auto" ? (systemDark ? "dark" : "light") : mode;

  return { mode, setMode, resolvedTheme };
}
