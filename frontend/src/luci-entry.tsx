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

const PROPERTY_STYLE_ID = "opensplit-tw-properties";

function registerTailwindPropertiesInDocument(cssUrl: string): void {
  if (document.getElementById(PROPERTY_STYLE_ID)) return;
  void fetch(cssUrl)
    .then((res) => (res.ok ? res.text() : ""))
    .then((cssText) => {
      if (!cssText || document.getElementById(PROPERTY_STYLE_ID)) return;
      const propMatches = cssText.match(
        /@property\s+--[a-zA-Z0-9_-]+\s*\{[^}]*\}/g,
      );
      if (!propMatches || propMatches.length === 0) return;
      const style = document.createElement("style");
      style.id = PROPERTY_STYLE_ID;
      style.textContent = propMatches.join("\n");
      document.head.appendChild(style);
    })
    .catch(() => {});
}

export function mount(
  hostEl: HTMLElement,
  bridge: LuciBridge,
  options: MountOptions = {},
): MountedApp {
  hostEl.style.display = "block";
  const shadow = hostEl.shadowRoot || hostEl.attachShadow({ mode: "open" });

  while (shadow.firstChild) {
    shadow.removeChild(shadow.firstChild);
  }

  const appContainer = document.createElement("div");
  appContainer.className = "opensplit-shadow-mount";

  const portalContainer = document.createElement("div");
  portalContainer.className = "opensplit-portal-mount";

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
    const link = document.createElement("link");
    link.rel = "stylesheet";
    link.href = options.cssUrl;
    link.addEventListener("load", reveal, { once: true });
    link.addEventListener("error", reveal, { once: true });
    revealTimer = window.setTimeout(reveal, 1500);
    shadow.appendChild(link);
    registerTailwindPropertiesInDocument(options.cssUrl);
  }

  shadow.appendChild(appContainer);
  shadow.appendChild(portalContainer);

  const root: Root = createRoot(appContainer);
  root.render(
    <StrictMode>
      <App
        bridge={bridge}
        initialPage={bridge.page}
        shadowHost={hostEl}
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
