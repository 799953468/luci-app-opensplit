import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./styles/index.css";
import { App } from "./App";
import type { PageKey } from "./types/opensplit";

function getPageFromLocation(): PageKey {
  const params = new URLSearchParams(window.location.search);
  const p = params.get("page");
  if (
    p === "overview" ||
    p === "general" ||
    p === "gateways" ||
    p === "rules" ||
    p === "devices"
  ) {
    return p;
  }
  return "overview";
}

const rootEl = document.getElementById("root");
if (rootEl) {
  createRoot(rootEl).render(
    <StrictMode>
      <App initialPage={getPageFromLocation()} />
    </StrictMode>,
  );
}
