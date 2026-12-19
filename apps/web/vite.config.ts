import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import vercel from "./vercel.json" with { type: "json" };

/** The production security headers from vercel.json, so `vite preview` behaves like the deployed site. */
const headers: Record<string, string> = Object.fromEntries(
  (vercel.headers.find((h) => h.source === "/(.*)")?.headers ?? []).map((h) => [h.key, h.value]),
);

export default defineConfig({
  plugins: [react()],
  worker: { format: "es" },
  build: {
    target: "es2022",
    // No inline polyfill script: the page runs under `script-src 'self'`.
    modulePreload: { polyfill: false },
    // Everything is emitted as files; nothing is inlined as data: URLs.
    assetsInlineLimit: 0,
    rolldownOptions: {
      // @shipbelt/core is pure (no work at import time), so the start page can leave out
      // the parts it doesn't use: the rule texts and report renderers load with the report.
      treeshake: {
        moduleSideEffects: [{ test: /[\\/]packages[\\/]core[\\/]src[\\/]/, sideEffects: false }],
      },
    },
  },
  preview: { headers },
});
