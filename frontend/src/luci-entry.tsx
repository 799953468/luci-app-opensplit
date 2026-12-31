import { StrictMode } from "react";
import { createRoot, type Root } from "react-dom/client";
import "./styles/index.css";
import { App } from "./App";
import type { LuciBridge } from "./types/opensplit";

export interface MountOptions {
  cssUrl?: string;
}

export interface MountedApp {
  unmount: () => void;
}

const CSS_LINK_ID = "opensplit-ui-css";

function ensureStylesheet(cssUrl: string, onReady: () => void): void {
  const existing = document.getElementById(CSS_LINK_ID) as HTMLLinkElement | null;
  if (existing) {
    if (existing.dataset.loaded === "1") {
      onReady();
      return;
    }
    if (existing.getAttribute("href") === cssUrl) {
      existing.addEventListener("load", onReady, { once: true });
      existing.addEventListener("error", onReady, { once: true });
      return;
    }
    existing.remove();
  }

  const link = document.createElement("link");
  link.id = CSS_LINK_ID;
  link.rel = "stylesheet";
  link.href = cssUrl;
  link.addEventListener(
    "load",
    () => {
      link.dataset.loaded = "1";
      onReady();
    },
    { once: true },
  );
  link.addEventListener("error", onReady, { once: true });
  document.head.appendChild(link);
}

export function mount(
  hostEl: HTMLElement,
  bridge: LuciBridge,
  options: MountOptions = {},
): MountedApp {
  hostEl.style.display = "block";
  hostEl.innerHTML = "";

  // Mount in Light DOM inside `.opensplit-ui-scope` so React Aria's document-level
  // pointer/focus/outside-click listeners work 100% natively with zero Shadow DOM retargeting!
  const appContainer = document.createElement("div");
  appContainer.className = "opensplit-ui-scope";

  const portalContainer = document.createElement("div");
  portalContainer.className = "opensplit-ui-scope opensplit-portal-mount";
  document.body.appendChild(portalContainer);

  let revealTimer: number | undefined;
  const reveal = () => {
    appContainer.style.visibility = "visible";
    if (revealTimer !== undefined) {
      window.clearTimeout(revealTimer);
      revealTimer = undefined;
    }
  };

  if (options.cssUrl) {
    appContainer.style.visibility = "hidden";
    revealTimer = window.setTimeout(reveal, 1500);
    ensureStylesheet(options.cssUrl, reveal);
  }

  hostEl.appendChild(appContainer);

  const root: Root = createRoot(appContainer);
  root.render(
    <StrictMode>
      <App
        bridge={bridge}
        initialPage={bridge.page}
        shadowHost={appContainer}
        portalContainer={portalContainer}
      />
    </StrictMode>,
  );

  let unmounted = false;
  let wasConnected = hostEl.isConnected;
  const cleanup = () => {
    if (unmounted) return;
    unmounted = true;
    observer.disconnect();
    if (revealTimer !== undefined) {
      window.clearTimeout(revealTimer);
    }
    root.unmount();
    portalContainer.remove();
  };

  const observer = new MutationObserver(() => {
    if (hostEl.isConnected) {
      wasConnected = true;
    } else if (wasConnected) {
      cleanup();
    }
  });
  observer.observe(document.body, { childList: true, subtree: true });

  return { unmount: cleanup };
}
