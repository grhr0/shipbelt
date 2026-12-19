import { describe, expect, it } from "vitest";
import { scan } from "../src/scan.js";
import { RULES } from "../src/rules/index.js";
import { cleanSampleProject, sampleProject } from "../src/sample/index.js";
import { findProviderSecrets, findSupabaseSecrets, maskSecret } from "../src/secrets.js";
import { looksBinary } from "../src/classify.js";
import { ignoreMatcher } from "../src/ignore-files.js";

describe("sample project", () => {
  it("is deterministic", () => {
    expect(sampleProject()).toEqual(sampleProject());
  });

  it("has a clean twin that triggers nothing", () => {
    expect(scan(cleanSampleProject()).findings).toEqual([]);
    expect(scan(cleanSampleProject(), { gitTracked: new Set(cleanSampleProject().map((f) => f.path)) }).findings).toEqual([]);
  });

  it("triggers every implemented rule", () => {
    const result = scan(sampleProject());
    const fired = new Set(result.findings.map((f) => f.ruleId));
    for (const rule of RULES) {
      if (rule.text.title.en === "TODO") continue;
      expect(fired, `rule ${rule.id}`).toContain(rule.id);
    }
  });
});

describe("repository hygiene", () => {
  it("no file in the repository contains a complete key-shaped string", async () => {
    // Every file a commit could include: sources, tests, scripts, workflows and docs of all
    // packages. Only what git ignores (node_modules, dist, local .env files …) is left out.
    const { readdirSync, readFileSync } = await import("node:fs");
    const { join } = await import("node:path");
    const { fileURLToPath } = await import("node:url");
    const root = fileURLToPath(new URL("../../../", import.meta.url));
    const ignored = ignoreMatcher([{ path: ".gitignore", content: readFileSync(join(root, ".gitignore"), "utf8") }], ".gitignore");
    const walk = (rel: string): string[] =>
      readdirSync(join(root, rel), { withFileTypes: true }).flatMap((entry) => {
        const path = rel ? `${rel}/${entry.name}` : entry.name;
        if (entry.isSymbolicLink()) return [];
        if (entry.isDirectory()) return entry.name === ".git" || ignored(`${path}/`) ? [] : walk(path);
        return entry.isFile() && !ignored(path) ? [path] : [];
      });
    const paths = walk("");
    // The walk really reaches every kind of folder (a broken .gitignore rule could hide one).
    for (const expected of [
      "packages/core/src/",
      "packages/core/test/",
      "packages/cli/src/",
      "packages/cli/test/",
      "apps/web/src/",
      "apps/web/test/",
      "apps/web/scripts/",
      "scripts/",
      ".github/workflows/",
      "README.md",
      "README.pl.md",
      "CONTRIBUTING.md",
      "packages/cli/README.md",
      "apps/web/README.md",
      "action.yml",
    ]) {
      expect(paths.some((path) => path === expected || path.startsWith(expected)), expected).toBe(true);
    }
    expect(paths.some((path) => path.split("/").includes("node_modules") || path.split("/").includes("dist"))).toBe(false);
    for (const path of paths) {
      const text = readFileSync(join(root, path), "utf8");
      if (looksBinary(text)) continue;
      // Only masked forms: a failure log (public on CI) must never hold a complete key.
      expect(findProviderSecrets(text).map((s) => `${s.provider} at ${s.index}: ${maskSecret(s.value)}`), path).toEqual([]);
      expect(findSupabaseSecrets(text).map((k) => `${k.format} at ${k.index}: ${maskSecret(k.value)}`), path).toEqual([]);
    }
  });
});
