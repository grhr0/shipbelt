import { describe, expect, it } from "vitest";
import { supabaseSecretKey } from "../src/rules/supabase-secret-key.js";
import { scan } from "../src/scan.js";
import { resolveFinding } from "../src/text.js";
import { k } from "../src/sample/fake.js";
import type { SourceFile } from "../src/types.js";
import { fake, findingsOf, NEXT_PKG, VITE_PKG } from "./helpers.js";

const RULE = "supabase-secret-key";

describe("supabase-secret-key", () => {
  it("flags a service_role JWT in browser code of a Vite app", () => {
    const key = fake.supabaseJwt("service_role");
    const findings = findingsOf(RULE, [VITE_PKG, { path: "src/lib/admin.ts", content: `export const k = "${key}";\n` }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", file: "src/lib/admin.ts", line: 1 });
    expect(findings[0]!.variant).toBeUndefined();
    expect(findings[0]!.secret).not.toContain(key.slice(10, 40));
    expect(findings[0]!.excerpt).not.toContain(key);
  });

  it("flags an sb_secret_ key in minified build output", () => {
    const key = fake.supabaseSecret();
    const bundle = `var a=1;function b(){return"x"}const c=createClient("https://abc.supabase.co","${key}");${"x".repeat(500)}`;
    const findings = findingsOf(RULE, [{ path: "dist/assets/index-3f9a.js", content: bundle }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", file: "dist/assets/index-3f9a.js" });
    expect(findings[0]!.excerpt.length).toBeLessThan(220);
  });

  it("does not flag the public anon or publishable keys", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "src/lib/supabase.ts", content: `createClient(url, "${fake.supabaseJwt("anon")}");\ncreateClient(url, "${fake.supabasePublishable()}");\n` },
    ]);
    expect(findings).toEqual([]);
  });

  it("only warns about a key hardcoded in server code", () => {
    const findings = findingsOf(RULE, [
      { path: "supabase/functions/admin/index.ts", content: `const key = "${fake.supabaseSecret()}";\n` },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "warning", variant: "server" });
  });

  it("is critical with a hedged text when it cannot tell where a file runs", () => {
    const findings = findingsOf(RULE, [NEXT_PKG, { path: "lib/db.ts", content: `export const key = "${fake.supabaseSecret()}";\n` }]);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "source" });
  });

  it("flags a secret key behind a public env prefix, but not a private variable", () => {
    const findings = findingsOf(RULE, [
      {
        path: ".env.local",
        content: `NEXT_PUBLIC_SUPABASE_URL=https://abc.supabase.co\nNEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY="${fake.supabaseJwt("service_role")}"\nSUPABASE_SECRET_KEY=${fake.supabaseSecret()}\n`,
      },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "env-public", line: 2 });
    expect(findings[0]!.vars).toMatchObject({ variable: "NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY", prefix: "NEXT_PUBLIC_" });
  });

  it("respects shipbelt-ignore comments", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "src/a.ts", content: `const k = "${fake.supabaseSecret()}"; // shipbelt-ignore\n// shipbelt-ignore-next-line\nconst j = "${fake.supabaseSecret()}";\n` },
    ]);
    expect(findings).toEqual([]);
  });

  it("ignores placeholder values", () => {
    const findings = findingsOf(RULE, [VITE_PKG, { path: "src/a.ts", content: `const k = "${k("sb", "_secret_", "x".repeat(28))}";\n` }]);
    expect(findings).toEqual([]);
  });

  it("skips node_modules and lock files", () => {
    const result = scan([
      { path: "node_modules/pkg/index.js", content: `"${fake.supabaseSecret()}"` },
      { path: "package-lock.json", content: `"${fake.supabaseSecret()}"` },
    ]);
    expect(result.findings).toEqual([]);
    expect(result.stats.filesScanned).toBe(0);
  });

  it("only warns, with a test text, about a key in a test or end-to-end setup file", () => {
    const paths = ["src/__tests__/rls.test.ts", "tests/e2e/seed.spec.ts", "e2e/global-setup.ts"];
    const findings = findingsOf(RULE, [VITE_PKG, ...paths.map((path) => ({ path, content: `export const admin = createClient(url, "${fake.supabaseJwt("service_role")}");\n` }))]);
    expect(findings.map((f) => f.file).sort()).toEqual([...paths].sort());
    for (const f of findings) {
      expect(f, f.file).toMatchObject({ severity: "warning", variant: "test" });
      expect(resolveFinding(supabaseSecretKey, f, "en").what).not.toMatch(/browser code|download/);
    }
  });

  it("is critical with a hedged text in build configs that copy values into the app", () => {
    const jwt = () => fake.supabaseJwt("service_role");
    const configs: SourceFile[][] = [
      [{ path: "package.json", content: JSON.stringify({ dependencies: { expo: "^54.0.0" } }) }, { path: "app.config.js", content: `export default { expo: { name: "app", extra: { supabaseUrl: "https://abc.supabase.co", supabaseKey: "${jwt()}" } } };\n` }],
      [VITE_PKG, { path: "vite.config.ts", content: `export default defineConfig({ define: { __SUPABASE_KEY__: JSON.stringify("${jwt()}") } });\n` }],
      [NEXT_PKG, { path: "next.config.js", content: `module.exports = { env: { SUPABASE_SERVICE_ROLE_KEY: "${jwt()}" } };\n` }],
    ];
    for (const files of configs) {
      const findings = findingsOf(RULE, files);
      expect(findings, files[1]!.path).toMatchObject([{ severity: "critical", variant: "source" }]);
      const what = resolveFinding(supabaseSecretKey, findings[0]!, "en").what;
      expect(what).toContain("can't tell for sure");
      expect(what).not.toContain("browsers don't get it");
    }
  });

  // Final review of round 2: a SvelteKit server bundle built from an ignored .env is a local file.
  it("skips a git-ignored server bundle, like hardcoded-secret, but not the browser part of the build", () => {
    const jwt = () => fake.supabaseJwt("service_role");
    const files: SourceFile[] = [
      { path: "package.json", content: JSON.stringify({ dependencies: { "@sveltejs/kit": "^2.0.0", "@sveltejs/adapter-node": "^5.0.0", "@supabase/supabase-js": "^2.0.0" } }) },
      { path: ".gitignore", content: "/build\n.env\n" },
      { path: "src/lib/server/admin.ts", content: 'import { SUPABASE_SERVICE_ROLE_KEY } from "$env/static/private";\n' },
      { path: "build/server/chunks/admin-x1.js", content: `const key = "${jwt()}";\n` },
      { path: "build/client/_app/immutable/nodes/2.js", content: `const key = "${jwt()}";\n` },
    ];
    const tracked = new Set([".gitignore", "package.json", "src/lib/server/admin.ts"]);
    expect(findingsOf(RULE, files, { gitTracked: tracked }).map((f) => `${f.severity} ${f.file}`)).toEqual(["critical build/client/_app/immutable/nodes/2.js"]);
    // Tracked by git, the same bundle is reported.
    tracked.add("build/server/chunks/admin-x1.js");
    expect(findingsOf(RULE, files, { gitTracked: tracked }).map((f) => f.file)).toContain("build/server/chunks/admin-x1.js");
  });
});

describe("supabase-secret-key: texts", () => {
  const key = () => fake.supabaseSecret();
  const findings = [
    ...findingsOf(RULE, [VITE_PKG, { path: "src/lib/admin.ts", content: `export const k = "${key()}";\n` }]),
    ...findingsOf(RULE, [{ path: "dist/assets/index.js", content: `const c=createClient(u,"${key()}");` }]),
    ...findingsOf(RULE, [NEXT_PKG, { path: "lib/db.ts", content: `export const k = "${key()}";\n` }]),
    ...findingsOf(RULE, [VITE_PKG, { path: "src/lib/admin.test.ts", content: `export const k = "${key()}";\n` }]),
    ...findingsOf(RULE, [{ path: "supabase/functions/admin/index.ts", content: `const k = "${key()}";\n` }]),
    ...findingsOf(RULE, [{ path: ".env.local", content: `VITE_SUPABASE_SECRET_KEY=${key()}\n` }]),
  ];

  it("covers every variant", () => {
    expect(findings.map((f) => [f.file, f.variant])).toEqual([
      ["src/lib/admin.ts", undefined],
      ["dist/assets/index.js", undefined],
      ["lib/db.ts", "source"],
      ["src/lib/admin.test.ts", "test"],
      ["supabase/functions/admin/index.ts", "server"],
      [".env.local", "env-public"],
    ]);
  });

  it("fills every placeholder in both languages and never asks to print the key", () => {
    for (const f of findings) {
      for (const lang of ["en", "pl"] as const) {
        const r = resolveFinding(supabaseSecretKey, f, lang);
        for (const text of [r.title, r.what, r.impact, ...r.fix, r.rotate ?? "", ...Object.values(r.prompts)]) {
          expect(text, `${f.variant}/${lang}`).not.toMatch(/\{[a-zA-Z]+\}/);
          expect(text.trim().length, `${f.variant}/${lang}`).toBeGreaterThan(0);
        }
        expect(r.rotate, `${f.variant}/${lang}`).toBeTruthy();
        for (const prompt of Object.values(r.prompts)) expect(prompt, `${f.variant}/${lang}`).toMatch(lang === "en" ? /never print|do not print|don't show me/i : /nie wypisuj|nie pokazuj/i);
        // Lovable, Bolt, v0 and Replit prompts name no file paths.
        expect(r.prompts.builder, `${f.variant}/${lang}`).not.toContain(f.file);
      }
    }
  });

  it("doesn't state as a fact what the hedged 'source' text says it can't tell", () => {
    const source = findings.find((f) => f.variant === "source")!;
    const en = resolveFinding(supabaseSecretKey, source, "en");
    const pl = resolveFinding(supabaseSecretKey, source, "pl");
    expect(en.impact).toMatch(/^If the key reaches the browser,/);
    expect(en.impact).toContain("If it doesn't, anyone who gets access to the code");
    expect(en.rotate).toMatch(/^To be safe, treat this key as leaked\./);
    expect(pl.impact).toMatch(/^Jeśli klucz trafia do przeglądarki,/);
    expect(pl.rotate).toMatch(/^Dla bezpieczeństwa traktuj ten klucz jak wyciek\./);
    for (const r of [en, pl]) expect(r.impact).not.toBe(resolveFinding(supabaseSecretKey, findings[0]!, r === en ? "en" : "pl").impact);
  });
});
