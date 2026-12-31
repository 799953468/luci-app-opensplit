import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import postcss, { type AtRule, type ChildNode, type Container, type Rule } from "postcss";
import { defineConfig, type Plugin } from "vite";

const SCOPE_CLASS = ".opensplit-ui-scope";

const LAYER_PREFIX: Record<string, string> = {
  theme: SCOPE_CLASS,
  base: SCOPE_CLASS,
  components: `${SCOPE_CLASS}${SCOPE_CLASS}`,
  utilities: `${SCOPE_CLASS}${SCOPE_CLASS}${SCOPE_CLASS}${SCOPE_CLASS}`,
};

function splitSelectors(selectorList: string): string[] {
  const parts: string[] = [];
  let cur = "";
  let parenDepth = 0;
  let bracketDepth = 0;
  let inQuote: string | null = null;
  for (let i = 0; i < selectorList.length; i++) {
    const ch = selectorList[i];
    if (inQuote) {
      cur += ch;
      if (ch === "\\" && i + 1 < selectorList.length) {
        cur += selectorList[++i];
      } else if (ch === inQuote) {
        inQuote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      inQuote = ch;
      cur += ch;
      continue;
    }
    if (ch === "(") parenDepth++;
    else if (ch === ")") parenDepth = Math.max(0, parenDepth - 1);
    else if (ch === "[") bracketDepth++;
    else if (ch === "]") bracketDepth = Math.max(0, bracketDepth - 1);
    else if (ch === "," && parenDepth === 0 && bracketDepth === 0) {
      if (cur.trim()) parts.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

function scopeSingleSelector(sel: string, prefix: string): string | null {
  const s = sel.trim();
  if (!s) return null;

  // Drop Shadow DOM :host selectors (replace with .opensplit-ui-scope equivalents)
  const hostFn = /^:host\((.+)\)$/.exec(s);
  if (hostFn) {
    return `${prefix}${hostFn[1].trim()}`;
  }
  if (s === ":host") {
    return prefix;
  }
  if (s.includes(":host")) {
    return s.replace(/:host/g, prefix);
  }

  // Drop ::view-transition rules so we never affect LuCI page transitions
  if (s.startsWith("::view-transition")) {
    return null;
  }

  // Map document-root selectors strictly to scope root
  if (s === ":root" || s === "html" || s === "body") {
    return prefix;
  }
  if (/^(?:html|body|:root)(?=[:.#[\s>+~]|$)/.test(s)) {
    return s.replace(/^(?:html|body|:root)/, prefix);
  }

  // Theme modifier roots (.dark, .light, .default, [data-theme=...])
  if (
    s === ".dark" ||
    s === ".light" ||
    s === ".default" ||
    /^\[data-theme=["']?(?:light|dark|default)["']?\]$/.test(s)
  ) {
    return `${prefix}${s}`;
  }

  // Universal / pseudo-element selectors (*, ::before, ::after, ::backdrop)
  if (s === "*" || s.startsWith("::")) {
    return `${prefix} ${s}`;
  }

  // If selector already starts with .opensplit-ui-scope, boost its prefix if needed
  if (s.startsWith(SCOPE_CLASS)) {
    return s.replace(SCOPE_CLASS, prefix);
  }

  return `${prefix} ${s}`;
}

function scopeContainer(container: Container, prefix: string): void {
  container.each((node: ChildNode) => {
    if (node.type === "rule") {
      const rule = node as Rule;
      // Don't touch keyframe stop rules (0%, 50%, from, to)
      if (
        rule.parent?.type === "atrule" &&
        /keyframes$/i.test((rule.parent as AtRule).name)
      ) {
        return;
      }
      const scoped = splitSelectors(rule.selector)
        .map((sel) => scopeSingleSelector(sel, prefix))
        .filter((x): x is string => Boolean(x));
      if (scoped.length === 0) {
        rule.remove();
      } else {
        rule.selector = Array.from(new Set(scoped)).join(", ");
      }
    } else if (node.type === "atrule") {
      const at = node as AtRule;
      if (
        at.name === "property" ||
        /keyframes$/i.test(at.name) ||
        at.name === "font-face" ||
        at.name === "charset"
      ) {
        return;
      }
      if (at.nodes && at.nodes.length > 0) {
        scopeContainer(at, prefix);
      }
    }
  });
}

function transformCssForLuciScope(cssText: string): string {
  const root = postcss.parse(cssText);
  const buckets: Record<
    "global" | "properties" | "theme" | "base" | "components" | "utilities",
    ChildNode[]
  > = {
    global: [],
    properties: [],
    theme: [],
    base: [],
    components: [],
    utilities: [],
  };

  for (const node of [...root.nodes]) {
    node.remove();
    if (node.type === "atrule") {
      const at = node as AtRule;
      if (
        at.name === "property" ||
        /keyframes$/i.test(at.name) ||
        at.name === "font-face" ||
        at.name === "charset"
      ) {
        buckets.global.push(at);
        continue;
      }
      if (at.name === "layer") {
        // Drop empty `@layer theme, base, components, utilities;` declaration
        if (!at.nodes || at.nodes.length === 0) {
          continue;
        }
        const layerName = at.params.trim();
        const children = [...at.nodes];
        for (const ch of children) ch.remove();
        if (layerName === "properties") {
          for (const ch of children) {
            if (ch.type === "atrule" || ch.type === "rule") {
              const wrap = postcss.root({ nodes: [ch] });
              scopeContainer(wrap, LAYER_PREFIX.base);
              buckets.properties.push(...wrap.nodes);
            }
          }
        } else if (
          layerName === "theme" ||
          layerName === "base" ||
          layerName === "components" ||
          layerName === "utilities"
        ) {
          const wrap = postcss.root({ nodes: children });
          scopeContainer(wrap, LAYER_PREFIX[layerName]);
          buckets[layerName].push(...wrap.nodes);
        } else {
          const wrap = postcss.root({ nodes: children });
          scopeContainer(wrap, LAYER_PREFIX.components);
          buckets.components.push(...wrap.nodes);
        }
        continue;
      }
      // Unlayered @media / @supports / @container -> treat as utilities
      const wrap = postcss.root({ nodes: [at] });
      scopeContainer(wrap, LAYER_PREFIX.utilities);
      buckets.utilities.push(...wrap.nodes);
      continue;
    }

    if (node.type === "rule") {
      const wrap = postcss.root({ nodes: [node] });
      scopeContainer(wrap, LAYER_PREFIX.utilities);
      buckets.utilities.push(...wrap.nodes);
    }
  }

  const outRoot = postcss.root({
    nodes: [
      ...buckets.global,
      ...buckets.properties,
      ...buckets.theme,
      ...buckets.base,
      ...buckets.components,
      ...buckets.utilities,
    ],
  });

  return outRoot.toString();
}

function luciScopeAndCacheBustPlugin(outDir: string): Plugin {
  return {
    name: "opensplit-luci-scope-and-cache-bust",
    apply: "build",
    closeBundle() {
      const jsPath = path.join(outDir, "opensplit-ui.js");
      const cssPath = path.join(outDir, "opensplit-ui.css");
      const bridgePath = path.join(outDir, "bridge.js");

      // 1. Transform compiled CSS into Light-DOM scoped, unlayered CSS
      //    (100% immune to LuCI cascade.css AND zero leakage to LuCI chrome!)
      if (fs.existsSync(cssPath)) {
        const rawCss = fs.readFileSync(cssPath, "utf8");
        const scopedCss = transformCssForLuciScope(rawCss);
        fs.writeFileSync(cssPath, scopedCss, "utf8");
      }

      // 2. Inject SHA-256 content hashes into bridge.js for automatic cache busting
      if (!fs.existsSync(bridgePath)) return;
      const hashFile = (filePath: string) =>
        fs.existsSync(filePath)
          ? crypto
              .createHash("sha256")
              .update(fs.readFileSync(filePath))
              .digest("hex")
              .slice(0, 10)
          : "dev";

      const jsHash = hashFile(jsPath);
      const cssHash = hashFile(cssPath);
      const raw = fs.readFileSync(bridgePath, "utf8");
      const updated = raw
        .replace(/__OPENSPLIT_JS_VER__/g, jsHash)
        .replace(/__OPENSPLIT_CSS_VER__/g, cssHash)
        .replace(/\r\n/g, "\n");
      fs.writeFileSync(bridgePath, updated, "utf8");
    },
  };
}

export default defineConfig(({ mode }) => {
  const isLuci = mode === "luci";
  const luciOutDir = path.resolve(
    __dirname,
    "../luci-app-opensplit/htdocs/luci-static/resources/opensplit",
  );

  return {
    plugins: [
      react(),
      tailwindcss(),
      ...(isLuci ? [luciScopeAndCacheBustPlugin(luciOutDir)] : []),
    ],
    define: isLuci
      ? {
          "process.env.NODE_ENV": JSON.stringify("production"),
        }
      : undefined,
    build: isLuci
      ? {
          outDir: luciOutDir,
          emptyOutDir: true,
          sourcemap: false,
          cssCodeSplit: false,
          target: "es2020",
          lib: {
            entry: path.resolve(__dirname, "src/luci-entry.tsx"),
            name: "OpenSplitUI",
            formats: ["iife"],
            fileName: () => "opensplit-ui.js",
          },
          rollupOptions: {
            output: {
              assetFileNames: (assetInfo) => {
                if (assetInfo.names?.some((name) => name.endsWith(".css"))) {
                  return "opensplit-ui.css";
                }
                return "assets/[name][extname]";
              },
            },
          },
        }
      : {
          outDir: "dist",
          target: "es2020",
        },
    server: {
      port: 5173,
      strictPort: false,
    },
  };
});
