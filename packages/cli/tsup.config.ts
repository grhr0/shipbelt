import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { defineConfig } from "tsup";

// The license of the one third-party package bundled into dist/cli.js, kept with its code.
const require = createRequire(import.meta.url);
const ignoreLicense = readFileSync(join(dirname(require.resolve("ignore")), "LICENSE-MIT"), "utf8").trim();

// One self-contained file: the engine (@shipbelt/core) and its only dependency
// (ignore) are bundled, so `npx shipbelt` installs nothing else.
export default defineConfig({
  entry: { cli: "src/cli.ts" },
  format: ["esm"],
  platform: "node",
  target: "node20",
  outDir: "dist",
  clean: true,
  splitting: false,
  sourcemap: false,
  minify: false,
  dts: false,
  noExternal: ["@shipbelt/core", "ignore"],
  banner: { js: "#!/usr/bin/env node" },
  footer: { js: `/*! Bundled package "ignore" (https://github.com/kaelzhang/node-ignore):\n${ignoreLicense.replace(/\*\//g, "* /")}\n*/` },
});
