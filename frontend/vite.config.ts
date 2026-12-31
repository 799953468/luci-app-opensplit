import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

function luciBridgeCacheBustPlugin(outDir: string): Plugin {
  return {
    name: "opensplit-luci-bridge-cache-bust",
    apply: "build",
    closeBundle() {
      const jsPath = path.join(outDir, "opensplit-ui.js");
      const cssPath = path.join(outDir, "opensplit-ui.css");
      const bridgePath = path.join(outDir, "bridge.js");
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
      ...(isLuci ? [luciBridgeCacheBustPlugin(luciOutDir)] : []),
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
