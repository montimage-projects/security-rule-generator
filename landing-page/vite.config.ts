import { resolve } from "node:path";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// Multi-page build: one HTML entry per page, so the output works on any static
// host (GitHub Pages, S3, nginx) without SPA fallback rules.
// base "./" keeps every asset link relative, so the site works from a sub-path.
export default defineConfig({
  base: "./",
  // Multi-page app: an unknown path is a 404, as on GitHub Pages, not a fallback to index.html.
  appType: "mpa",
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": resolve(import.meta.dirname, "src") } },
  build: {
    rollupOptions: {
      input: {
        index: resolve(import.meta.dirname, "index.html"),
        catalog: resolve(import.meta.dirname, "catalog.html"),
        docs: resolve(import.meta.dirname, "docs.html"),
        changelog: resolve(import.meta.dirname, "changelog.html"),
        privacy: resolve(import.meta.dirname, "privacy.html"),
        "tii-ssrc-23": resolve(import.meta.dirname, "tii-ssrc-23.html"),
        kitsune: resolve(import.meta.dirname, "kitsune.html"),
        "attack-us26": resolve(import.meta.dirname, "attack-us26.html"),
      },
    },
  },
});
