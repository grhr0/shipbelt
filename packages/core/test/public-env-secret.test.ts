import ts from "typescript";
import { describe, expect, it } from "vitest";
import { scan } from "../src/scan.js";
import { ruleById } from "../src/rules/index.js";
import { resolveFinding } from "../src/text.js";
import { createFake, k } from "../src/sample/fake.js";
import { cleanSampleProject, sampleProject } from "../src/sample/index.js";
import { files as sampleFiles } from "../src/sample/files/public-env-secret.js";
import type { Finding, SourceFile } from "../src/types.js";
import { fake, findingsOf, NEXT_PKG, VITE_PKG } from "./helpers.js";

const RULE = "public-env-secret";

const SVELTE_PKG: SourceFile = {
  path: "package.json",
  content: JSON.stringify({ devDependencies: { "@sveltejs/kit": "^2.0.0", svelte: "^5.0.0", vite: "^7.0.0" } }),
};

describe("public-env-secret: env files", () => {
  it("flags a provider key behind a public prefix as critical", () => {
    const key = fake.openai();
    const findings = findingsOf(RULE, [
      { path: ".env.local", content: `VITE_SUPABASE_URL=https://abc.supabase.co\nVITE_OPENAI_API_KEY=${key}\n` },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", file: ".env.local", line: 2, column: 21 });
    expect(findings[0]!.variant).toBeUndefined();
    expect(findings[0]!.vars).toMatchObject({
      variable: "VITE_OPENAI_API_KEY",
      prefix: "VITE_",
      suggested: "OPENAI_API_KEY",
      provider: "OpenAI API key",
      keyPrefix: "sk-proj-",
    });
    expect(findings[0]!.secret).not.toContain(key.slice(12, 40));
    expect(findings[0]!.excerpt).toContain("VITE_OPENAI_API_KEY=");
    expect(findings[0]!.excerpt).not.toContain(key);
    expect(findings[0]!.excerpt).not.toContain(key.slice(12, 40));
  });

  it("handles quotes, export and other prefixes", () => {
    const findings = findingsOf(RULE, [
      {
        path: ".env",
        content: `export NEXT_PUBLIC_ANTHROPIC_API_KEY="${fake.anthropic()}"\nEXPO_PUBLIC_PAYMENTS='${fake.stripe()}'\n`,
      },
    ]);
    expect(findings.map((f) => [f.line, f.severity, f.vars.variable, f.vars.provider])).toEqual([
      [1, "critical", "NEXT_PUBLIC_ANTHROPIC_API_KEY", "Anthropic API key"],
      [2, "critical", "EXPO_PUBLIC_PAYMENTS", "Stripe secret key"],
    ]);
    expect(findings[1]!.vars.suggested).toBe("PAYMENTS");
  });

  it("finds a key inside a longer value and masks the whole value in the excerpt", () => {
    const key = fake.openai();
    const findings = findingsOf(RULE, [{ path: ".env", content: `VITE_AUTH_HEADER="Bearer ${key}"\n` }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", line: 1, column: 26 });
    expect(findings[0]!.excerpt).toContain("VITE_AUTH_HEADER=");
    expect(findings[0]!.excerpt).not.toContain(key.slice(12, 40));
  });

  it("uses the variable name to tell a Gemini key from a Firebase web key", () => {
    const findings = findingsOf(RULE, [
      {
        path: ".env",
        content: `VITE_GEMINI_API_KEY=${fake.gemini()}\nNEXT_PUBLIC_FIREBASE_API_KEY=${fake.firebaseWebKey()}\n`,
      },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", line: 1 });
    expect(findings[0]!.vars.provider).toBe("Google Gemini API key");
  });

  it("warns about a secret-looking name in .env.example, even without a value", () => {
    const findings = findingsOf(RULE, [
      { path: ".env.example", content: "# Copy to .env.local\nVITE_SUPABASE_URL=\nVITE_SUPABASE_ANON_KEY=\nVITE_OPENAI_API_KEY=\n" },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "warning", variant: "name", line: 4, column: 1 });
    expect(findings[0]!.secret).toBeUndefined();
    expect(findings[0]!.vars).toMatchObject({ variable: "VITE_OPENAI_API_KEY", suggested: "OPENAI_API_KEY" });
  });

  it("warns about a secret-looking name with an unrecognised value, and masks the value", () => {
    const password = fake.random(18);
    const findings = findingsOf(RULE, [{ path: ".env", content: `NEXT_PUBLIC_DB_PASSWORD=${password}\n` }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "warning", variant: "name" });
    expect(findings[0]!.excerpt).not.toContain(password);
    expect(findings[0]!.excerpt).toContain("NEXT_PUBLIC_DB_PASSWORD");
  });

  it("reports a variable once: the key in .env.local, not the empty template line", () => {
    const findings = findingsOf(RULE, [
      { path: ".env.example", content: "VITE_OPENAI_API_KEY=\nVITE_DB_PASSWORD=\n" },
      { path: ".env.local", content: `VITE_OPENAI_API_KEY=${fake.openai()}\nVITE_DB_PASSWORD=${fake.random(16)}\n` },
    ]);
    expect(findings.map((f) => [f.file, f.vars.variable, f.severity])).toEqual([
      [".env.local", "VITE_OPENAI_API_KEY", "critical"],
      [".env.local", "VITE_DB_PASSWORD", "warning"],
    ]);
  });

  it("does not flag public keys, public settings or private variables", () => {
    const findings = findingsOf(RULE, [
      {
        path: ".env.local",
        content: [
          "VITE_SUPABASE_URL=https://abc.supabase.co",
          `VITE_SUPABASE_ANON_KEY=${fake.supabaseJwt("anon")}`,
          `VITE_SUPABASE_PUBLISHABLE_KEY=${fake.supabasePublishable()}`,
          `NEXT_PUBLIC_FIREBASE_API_KEY=${fake.firebaseWebKey()}`,
          "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_live_" + fake.random(24),
          "VITE_CLAUDE_MODEL=claude-sonnet-4-5",
          "VITE_OPENAI_MAX_TOKENS=1024",
          "VITE_GEMINI_TOKEN_LIMIT=8000",
          "VITE_PASSWORD_MIN_LENGTH=8",
          "VITE_ENABLE_SECRET_MODE=true",
          "NEXT_PUBLIC_AUTH_TOKEN_KEY=auth_token",
          "VITE_SECRET_SANTA_URL=https://santa.example.com/join",
          "VITE_AWS_ACCESS_KEY_ID=",
          "VITE_SUPABASE_DB_URL=https://abc.supabase.co",
          `OPENAI_API_KEY=${fake.openai()}`,
          `SUPABASE_SECRET_KEY=${fake.supabaseSecret()}`,
          "DB_PASSWORD=" + fake.random(16),
          "VITE_OPENAI_API_KEY=true",
          "",
        ].join("\n"),
      },
    ]);
    expect(findings).toEqual([]);
  });

  it("does not flag a public value in a variable with a scary name", () => {
    const findings = findingsOf(RULE, [
      { path: ".env", content: `VITE_SUPABASE_SERVICE_ROLE_KEY=${fake.supabaseJwt("anon")}\n` },
      VITE_PKG,
      { path: "src/lib/supabase.ts", content: "createClient(url, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY);\n" },
    ]);
    expect(findings).toEqual([]);
  });

  it("leaves Supabase secret keys to supabase-secret-key, also in code that reads them", () => {
    const files: SourceFile[] = [
      VITE_PKG,
      { path: ".env", content: `VITE_SUPABASE_SERVICE_ROLE_KEY=${fake.supabaseJwt("service_role")}\n` },
      { path: "src/lib/admin.ts", content: "export const key = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;\n" },
    ];
    expect(findingsOf(RULE, files)).toEqual([]);
    expect(findingsOf("supabase-secret-key", files)).toHaveLength(1);
  });

  it("ignores placeholder values in a provider format", () => {
    const findings = findingsOf(RULE, [{ path: ".env", content: `NEXT_PUBLIC_DATA=${k("sk", "-proj-", "x".repeat(46))}\n` }]);
    expect(findings).toEqual([]);
  });

  it("respects shipbelt-ignore comments in env files", () => {
    const findings = findingsOf(RULE, [
      {
        path: ".env",
        content: `# shipbelt-ignore-next-line\nVITE_DEMO_PASSWORD=${fake.random(12)}\nVITE_OPENAI_API_KEY=${fake.openai()} # shipbelt-ignore\n`,
      },
    ]);
    expect(findings).toEqual([]);
  });
});

describe("public-env-secret: source code", () => {
  it("warns once per variable, at the first reference in browser code", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      {
        path: "src/lib/ai.ts",
        content: `import OpenAI from "openai";\n\nexport const openai = new OpenAI({\n  apiKey: import.meta.env.VITE_OPENAI_API_KEY,\n  dangerouslyAllowBrowser: true,\n});\nconsole.log(import.meta.env.VITE_OPENAI_API_KEY ? "AI on" : "AI off");\n`,
      },
      { path: "src/pages/Chat.tsx", content: "const key = import.meta.env.VITE_OPENAI_API_KEY;\n" },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "warning", variant: "code", file: "src/lib/ai.ts", line: 4, column: 27 });
    expect(findings[0]!.vars).toMatchObject({ variable: "VITE_OPENAI_API_KEY", prefix: "VITE_", suggested: "OPENAI_API_KEY" });
  });

  it("prefers browser code over files it can't place", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "shared/config.ts", content: "export const k = import.meta.env.VITE_RESEND_API_KEY;\n" },
      { path: "src/email.ts", content: "send(import.meta.env.VITE_RESEND_API_KEY);\n" },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.file).toBe("src/email.ts");
  });

  it("recognises process.env, bracket access and destructuring", () => {
    const findings = findingsOf(RULE, [
      NEXT_PKG,
      { path: "lib/pay.ts", content: `export const stripeKey = process.env["NEXT_PUBLIC_STRIPE_SECRET_KEY"];\n` },
      { path: "lib/sms.ts", content: "const { NEXT_PUBLIC_TWILIO_AUTH_TOKEN: token, NEXT_PUBLIC_APP_NAME } = process.env;\n" },
      { path: "lib/flags.ts", content: "export const on = process.env?.NEXT_PUBLIC_ADMIN_KEY;\n" },
    ]);
    expect(findings.map((f) => [f.file, f.vars.variable, f.line, f.column])).toEqual([
      ["lib/flags.ts", "NEXT_PUBLIC_ADMIN_KEY", 1, 32],
      ["lib/pay.ts", "NEXT_PUBLIC_STRIPE_SECRET_KEY", 1, 39],
      ["lib/sms.ts", "NEXT_PUBLIC_TWILIO_AUTH_TOKEN", 1, 9],
    ]);
  });

  it("recognises SvelteKit's $env/static/public and $env/dynamic/public", () => {
    const findings = findingsOf(RULE, [
      SVELTE_PKG,
      {
        path: "src/routes/+page.svelte",
        content: `<script>\n  import { PUBLIC_SUPABASE_URL, PUBLIC_OPENAI_API_KEY as key } from "$env/static/public";\n</script>\n`,
      },
      {
        path: "src/lib/mail.ts",
        content: `import { env } from "$env/dynamic/public";\nexport const mail = () => send(env.PUBLIC_RESEND_API_KEY);\n`,
      },
    ]);
    expect(findings.map((f) => [f.file, f.vars.variable, f.line, f.vars.prefix])).toEqual([
      ["src/lib/mail.ts", "PUBLIC_RESEND_API_KEY", 2, "PUBLIC_"],
      ["src/routes/+page.svelte", "PUBLIC_OPENAI_API_KEY", 2, "PUBLIC_"],
    ]);
  });

  it("recognises %VITE_…% in index.html", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "index.html", content: `<script>window.MAPS_KEY = "%VITE_GOOGLE_MAPS_KEY%"; window.AI = "%VITE_GROQ_API_KEY%";</script>\n` },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.vars.variable).toBe("VITE_GROQ_API_KEY");
  });

  it("skips code references to variables an env file already explains", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: ".env.local", content: `VITE_OPENAI_API_KEY=${fake.openai()}\n` },
      { path: ".env.example", content: "VITE_RESEND_API_KEY=\n" },
      { path: "src/lib/ai.ts", content: "export const a = import.meta.env.VITE_OPENAI_API_KEY;\nexport const b = import.meta.env.VITE_RESEND_API_KEY;\n" },
    ]);
    expect(findings.map((f) => [f.file, f.variant ?? "default"])).toEqual([
      [".env.local", "default"],
      [".env.example", "name"],
    ]);
  });

  it("does not flag server code, public names, comments, docs, tests or type declarations", () => {
    const findings = findingsOf(RULE, [
      NEXT_PKG,
      { path: "app/api/chat/route.ts", content: "const key = process.env.OPENAI_API_KEY;\nconst old = process.env.NEXT_PUBLIC_OPENAI_API_KEY;\n" },
      { path: "supabase/functions/ai/index.ts", content: "const key = Deno.env.get('OPENAI_API_KEY');\n" },
      { path: "app/actions.ts", content: `"use server";\nexport const k = process.env.NEXT_PUBLIC_ANTHROPIC_API_KEY;\n` },
      {
        path: "app/page.tsx",
        content: [
          `"use client";`,
          "const url = process.env.NEXT_PUBLIC_SUPABASE_URL;",
          "const anon = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;",
          "const pk = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY;",
          "const fb = process.env.NEXT_PUBLIC_FIREBASE_API_KEY;",
          "const model = process.env.NEXT_PUBLIC_CLAUDE_MODEL;",
          "const max = process.env.NEXT_PUBLIC_OPENAI_MAX_TOKENS;",
          "const secret = process.env.OPENAI_API_KEY;",
          "// const key = process.env.NEXT_PUBLIC_OPENAI_API_KEY;",
          "fetch('/api/chat'); // was: process.env.NEXT_PUBLIC_GROQ_API_KEY",
          "/* process.env.NEXT_PUBLIC_XAI_API_KEY */",
          "",
        ].join("\n"),
      },
      { path: "README.md", content: "Set `import.meta.env.VITE_OPENAI_API_KEY` in .env.local\n" },
      { path: "app/__tests__/ai.test.ts", content: "process.env.NEXT_PUBLIC_OPENAI_API_KEY = 'test';\n" },
      { path: "env.d.ts", content: "interface ImportMetaEnv { readonly VITE_OPENAI_API_KEY: string }\ndeclare const k: typeof import.meta.env.VITE_OPENAI_API_KEY;\n" },
      { path: ".next/static/chunks/app.js", content: `var k=process.env.NEXT_PUBLIC_OPENAI_API_KEY;` },
    ]);
    expect(findings).toEqual([]);
  });

  it("does not flag a database-URL name used as the Supabase project URL", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "src/lib/supabase.ts", content: "export const supabase = createClient(import.meta.env.VITE_SUPABASE_DB_URL, anonKey);\n" },
    ]);
    expect(findings).toEqual([]);
  });

  it("masks a key written on the same line as the reference", () => {
    const key = fake.groq();
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "src/lib/ai.ts", content: `const key = import.meta.env.VITE_GROQ_API_KEY || "${key}";\n` },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.excerpt).toContain("VITE_GROQ_API_KEY");
    expect(findings[0]!.excerpt).not.toContain(key);
  });

  it("respects shipbelt-ignore in code", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "src/a.ts", content: "const k = import.meta.env.VITE_ADMIN_KEY; // shipbelt-ignore\n" },
    ]);
    expect(findings).toEqual([]);
  });

  it("suggests an ignore comment that fits the line: an HTML comment in page markup, // in code", () => {
    const rule = ruleById(RULE)!;
    const html = `<!doctype html>\n<html>\n<head>\n<script>window.STRIPE_KEY = "%VITE_STRIPE_SECRET_KEY%";</script>\n<script type="module">\n  const k = "%VITE_OPENAI_API_KEY%";\n</script>\n</head>\n</html>\n`;
    const vue = `<template>\n  <a :data-key="import.meta.env.VITE_PAY_SECRET_KEY">pay</a>\n</template>\n<script setup>\nconst t = import.meta.env.VITE_DB_PASSWORD;\n</script>\n`;
    const svelte = `<script>\n  const a = import.meta.env.VITE_ADMIN_SECRET;\n</script>\n<p data-k={import.meta.env.VITE_GROQ_API_KEY}>x</p>\n`;
    const astro = `---\nconst a = import.meta.env.PUBLIC_API_SECRET;\n---\n<p>{import.meta.env.PUBLIC_ANTHROPIC_API_KEY}</p>\n`;
    const files: SourceFile[] = [
      VITE_PKG,
      { path: "index.html", content: html },
      { path: "src/Pay.vue", content: vue },
      { path: "src/Shop.svelte", content: svelte },
      { path: "src/pages/index.astro", content: astro },
      { path: "src/App.tsx", content: "export const s = import.meta.env.VITE_GITHUB_TOKEN;\n" },
      // Final review of round 2: among JSX children `//` is page text.
      {
        path: "src/J.tsx",
        content: [
          "export function J() {",
          "  return (",
          "    <div data-k={import.meta.env.VITE_WEBHOOK_SECRET}>",
          "      {import.meta.env.VITE_RESEND_API_KEY}",
          "      <p>{import.meta.env.VITE_SMTP_PASSWORD}</p>",
          "      <i",
          "        data-t={import.meta.env.VITE_SENDGRID_API_KEY}",
          "      />",
          "    </div>",
          "  );",
          "}",
          "export const K = () => <p>{import.meta.env.VITE_JWT_SECRET}</p>;",
          "",
        ].join("\n"),
      },
    ];
    const findings = findingsOf(RULE, files);
    const comments = Object.fromEntries(findings.map((f) => [`${f.file}:${f.line}`, f.vars.ignoreComment]));
    expect(comments).toEqual({
      "index.html:4": "<!-- shipbelt-ignore -->",
      "index.html:6": "// shipbelt-ignore",
      "src/Pay.vue:2": "<!-- shipbelt-ignore -->",
      "src/Pay.vue:5": "// shipbelt-ignore",
      "src/Shop.svelte:2": "// shipbelt-ignore",
      "src/Shop.svelte:4": "<!-- shipbelt-ignore -->",
      "src/pages/index.astro:2": "// shipbelt-ignore",
      "src/pages/index.astro:4": "<!-- shipbelt-ignore -->",
      "src/App.tsx:1": "// shipbelt-ignore",
      "src/J.tsx:3": "{/* shipbelt-ignore */}",
      "src/J.tsx:4": "{/* shipbelt-ignore */}",
      "src/J.tsx:5": "{/* shipbelt-ignore */}",
      "src/J.tsx:7": "// shipbelt-ignore",
      "src/J.tsx:12": "// shipbelt-ignore",
    });
    const markup = findings.find((f) => f.file === "index.html" && f.line === 4)!;
    expect(resolveFinding(rule, markup, "en").fix.at(-1)).toBe(
      "If the value really is public by design (for example a publishable key), add the comment <!-- shipbelt-ignore --> at the end of line 4 of index.html instead.",
    );
    expect(resolveFinding(rule, markup, "pl").fix.at(-1)).toBe(
      "Jeśli ta wartość naprawdę jest z założenia publiczna (np. klucz publishable), dodaj zamiast tego na końcu linii 4 pliku index.html komentarz <!-- shipbelt-ignore -->.",
    );
    // Following the advice silences every finding.
    const silenced = files.map((file) => {
      const own = findings.filter((f) => f.file === file.path);
      if (own.length === 0) return file;
      const content = file.content
        .split("\n")
        .map((line, i) => {
          const f = own.find((x) => x.line === i + 1);
          return f ? `${line} ${f.vars.ignoreComment}` : line;
        })
        .join("\n");
      return { ...file, content };
    });
    expect(findingsOf(RULE, silenced)).toEqual([]);
  });

  // Round 3: `.map` and ternary bodies, `return (<p>…</p>` and a semicolon-less
  // `const el = <span>…</span>` end in code; a text child line ends among children.
  it("suggests an ignore comment that keeps JSX valid and off the page", () => {
    const lines = [
      "export function L({ items, ok }: { items: string[]; ok: boolean }) {",
      "  const el = <span>{import.meta.env.VITE_STRIPE_SECRET_KEY}</span>",
      "  const list = items.map((i) => (",
      "    <li key={i}>{import.meta.env.VITE_OPENAI_API_KEY}</li>",
      "  ));",
      "  const t = ok ? (",
      "    <b>{import.meta.env.VITE_DB_PASSWORD}</b>",
      "  ) : null;",
      "  if (!ok) return (<p>{import.meta.env.VITE_JWT_SECRET}</p>",
      "  );",
      "  return (",
      '    <div title="a // b" data-x={/[<"]/.test("<p>") ? `${1}` : "x"}>',
      "      Key: {import.meta.env.VITE_RESEND_API_KEY}",
      "      {items.length > 1 && <i>{import.meta.env.VITE_SMTP_PASSWORD}</i>}",
      "      <>",
      "        {String(import.meta.env.VITE_GITHUB_TOKEN)}",
      "      </>",
      "      {el}{list}{t}",
      "    </div>",
      "  );",
      "}",
      "const re = /<p>/g; const s = '<div>'; const n = 1 < 2;",
      "const F = <T,>(x: T) => x; export const M = () => <p>{import.meta.env.VITE_WEBHOOK_SECRET}</p>;",
      "",
    ];
    const file: SourceFile = { path: "src/L.tsx", content: lines.join("\n") };
    const findings = findingsOf(RULE, [VITE_PKG, file]);
    const comments = Object.fromEntries(findings.map((f) => [f.line, f.vars.ignoreComment]));
    const code = "// shipbelt-ignore";
    const jsx = "{/* shipbelt-ignore */}";
    expect(comments).toEqual({ 2: code, 4: code, 7: code, 9: code, 13: jsx, 14: jsx, 16: jsx, 23: code });

    const transpile = (content: string) =>
      ts.transpileModule(content, {
        fileName: "L.tsx",
        reportDiagnostics: true,
        compilerOptions: { jsx: ts.JsxEmit.React, removeComments: true, target: ts.ScriptTarget.ES2022 },
      });
    expect(transpile(file.content).diagnostics).toEqual([]);
    const silenced = lines.map((line, i) => (comments[i + 1] ? `${line} ${comments[i + 1]}` : line)).join("\n");
    const out = transpile(silenced);
    // The advice keeps the file valid, and no comment ends up as page text.
    expect(out.diagnostics?.map((d) => ts.flattenDiagnosticMessageText(d.messageText, "\n"))).toEqual([]);
    expect(out.outputText).not.toContain("shipbelt-ignore");
    expect(findingsOf(RULE, [VITE_PKG, { ...file, content: silenced }])).toEqual([]);
  });
});

describe("public-env-secret: build configs that publish variables", () => {
  /** Google AI Studio's generated Vite config: the Gemini key from .env.local goes into the bundle. */
  const AI_STUDIO_VITE = `import { defineConfig, loadEnv } from "vite";
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, ".", "");
  return {
    define: {
      "process.env.API_KEY": JSON.stringify(env.GEMINI_API_KEY),
      "process.env.GEMINI_API_KEY": JSON.stringify(env.GEMINI_API_KEY),
    },
  };
});
`;

  it("warns once about a variable that Vite's define copies into the bundle", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: ".env.local", content: `GEMINI_API_KEY=${fake.gemini()}\n` },
      { path: "vite.config.ts", content: AI_STUDIO_VITE },
    ]);
    expect(findings).toMatchObject([{ severity: "warning", variant: "config", file: "vite.config.ts", line: 6, vars: { variable: "GEMINI_API_KEY", framework: "Vite" } }]);
    const r = resolveFinding(ruleById(RULE)!, findings[0]!, "en");
    expect(r.what).toContain("vite.config.ts makes Vite copy GEMINI_API_KEY into the code your users download");
  });

  it("warns when define publishes everything loadEnv(…, '') reads, but not loadEnv's default VITE_ variables", () => {
    const config = (prefixes: string) => `export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd()${prefixes});
  return { define: { "process.env": env } };
});
`;
    const files = (prefixes: string): SourceFile[] => [
      VITE_PKG,
      { path: ".env", content: `OPENAI_API_KEY=${fake.openai()}\nAPP_NAME=demo\n` },
      { path: "vite.config.ts", content: config(prefixes) },
    ];
    expect(findingsOf(RULE, files(`, ""`))).toMatchObject([{ variant: "config", vars: { variable: "OPENAI_API_KEY" } }]);
    expect(findingsOf(RULE, files(""))).toEqual([]);
  });

  it("warns about variables that envPrefix makes public", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: ".env", content: `OPENAI_API_KEY=${fake.openai()}\n` },
      { path: "vite.config.ts", content: `export default defineConfig({ envPrefix: ["VITE_", "OPENAI_"] });\n` },
    ]);
    expect(findings).toMatchObject([{ variant: "config", vars: { variable: "OPENAI_API_KEY", framework: "Vite" } }]);
    expect(findings[0]!.vars.how).toContain("envPrefix");
  });

  it("warns about Next.js env, Nuxt runtimeConfig.public and Expo extra", () => {
    const next = findingsOf(RULE, [NEXT_PKG, { path: "next.config.js", content: `module.exports = { env: { OPENAI_API_KEY: process.env.OPENAI_API_KEY } };\n` }]);
    expect(next).toMatchObject([{ variant: "config", file: "next.config.js", vars: { variable: "OPENAI_API_KEY", framework: "Next.js" } }]);
    const nuxt = findingsOf(RULE, [{ path: "nuxt.config.ts", content: `export default defineNuxtConfig({ runtimeConfig: { apiSecret: "", public: { openaiKey: "" } } });\n` }]);
    expect(nuxt).toMatchObject([{ variant: "config", vars: { variable: "NUXT_PUBLIC_OPENAI_KEY", framework: "Nuxt" } }]);
    const expo = findingsOf(RULE, [
      { path: "app.config.ts", content: `import { ExpoConfig } from "expo/config";\nexport default (): ExpoConfig => ({ name: "app", slug: "app", extra: { openaiKey: process.env.OPENAI_API_KEY, apiUrl: process.env.API_URL } });\n` },
    ]);
    expect(expo).toMatchObject([{ variant: "config", line: 2, vars: { variable: "OPENAI_API_KEY", framework: "Expo" } }]);
  });

  it("stays quiet about public settings, literal keys (hardcoded-secret reports them) and Angular's app.config", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      {
        path: "vite.config.ts",
        content: `export default defineConfig({
  define: {
    "process.env.NODE_ENV": JSON.stringify(process.env.NODE_ENV),
    "import.meta.env.STRIPE_PUBLISHABLE_KEY": JSON.stringify(process.env.STRIPE_PUBLISHABLE_KEY),
    "import.meta.env.OPENAI_MAX_TOKENS": JSON.stringify(process.env.OPENAI_MAX_TOKENS),
    __BAKED__: JSON.stringify("${fake.openai()}"),
  },
});
`,
      },
      { path: "web/next.config.mjs", content: `export default { env: { SUPABASE_URL: process.env.SUPABASE_URL, APP_VERSION: "1.2.0" } };\n` },
      { path: "mobile/app.config.js", content: `export default { expo: { name: "app", extra: { supabaseUrl: process.env.SUPABASE_URL, eas: { projectId: "abc" } } } };\n` },
      { path: "src/app/app.config.ts", content: `export const appConfig: ApplicationConfig = { providers: [provideHttpClient()], extra: { token: process.env.API_TOKEN } };\n` },
    ]);
    expect(findings).toEqual([]);
  });

  it("reports a variable once when its env file already explains it", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: ".env.local", content: `VITE_OPENAI_API_KEY=${fake.openai()}\n` },
      { path: "vite.config.ts", content: `export default defineConfig({ define: { __KEY__: JSON.stringify(process.env.VITE_OPENAI_API_KEY) } });\n` },
    ]);
    expect(findings.map((f) => [f.file, f.variant])).toEqual([[".env.local", undefined]]);
  });
});

describe("public-env-secret: texts", () => {
  const rule = ruleById(RULE)!;
  const findings: Finding[] = [
    ...findingsOf(RULE, [{ path: ".env.local", content: `VITE_OPENAI_API_KEY=${fake.openai()}\n` }]),
    ...findingsOf(RULE, [{ path: ".env", content: `NEXT_PUBLIC_GITHUB_TOKEN=${fake.github()}\nEXPO_PUBLIC_PK=${createFake(3).privateKey().replace(/\n/g, "\\n")}\n` }]),
    ...findingsOf(RULE, [{ path: ".env.example", content: "NEXT_PUBLIC_STRIPE_SECRET_KEY=\n" }]),
    ...findingsOf(RULE, [VITE_PKG, { path: "src/a.ts", content: "import.meta.env.VITE_ANTHROPIC_API_KEY;\n" }]),
    ...findingsOf(RULE, [NEXT_PKG, { path: "next.config.js", content: "module.exports = { env: { OPENAI_API_KEY: process.env.OPENAI_API_KEY } };\n" }]),
  ];

  it("covers every variant", () => {
    expect(new Set(findings.map((f) => f.variant ?? "default"))).toEqual(new Set(["default", "name", "code", "config"]));
    expect(findings.map((f) => f.vars.provider).filter(Boolean)).toEqual(["OpenAI API key", "GitHub token", "private key"]);
  });

  it("fills every placeholder, in both languages", () => {
    for (const finding of findings) {
      for (const lang of ["en", "pl"] as const) {
        const r = resolveFinding(rule, finding, lang);
        const all = [r.title, r.what, r.impact, ...r.fix, r.rotate ?? "", r.prompts.generic, r.prompts.builder, r.prompts.agent];
        for (const text of all) expect(text, `${finding.variant ?? "default"}/${lang}: ${text}`).not.toMatch(/\{[a-zA-Z]+\}/);
        expect(r.fix.length).toBeGreaterThan(0);
        expect(r.rotate).toBeTruthy();
      }
    }
  });

  it("tells every prompt not to print the secret", () => {
    for (const finding of findings) {
      const en = resolveFinding(rule, finding, "en").prompts;
      const pl = resolveFinding(rule, finding, "pl").prompts;
      for (const prompt of Object.values(en)) expect(prompt).toMatch(/never print|do not print|don't show me/i);
      for (const prompt of Object.values(pl)) expect(prompt).toMatch(/nie wypisuj|nie pokazuj mi/i);
    }
  });

  it("opens the Polish builder prompts with \"Sprawdzenie bezpieczeństwa:\" where the finding is a check, and names no file in them", () => {
    for (const finding of findings) {
      const builder = resolveFinding(rule, finding, "pl").prompts.builder;
      expect(builder).not.toContain("Kontrola bezpieczeństwa");
      expect(builder, finding.variant).not.toContain(finding.file);
    }
    const name = findings.find((f) => f.variant === "name")!;
    expect(resolveFinding(rule, name, "pl").prompts.builder).toMatch(/^Sprawdzenie bezpieczeństwa:/);
  });

  it("quotes the framework's documentation where it has one", () => {
    const vite = resolveFinding(rule, findings[0]!, "en");
    expect(vite.what).toContain("Vite's documentation");
    const expo = findings.find((f) => f.vars.prefix === "EXPO_PUBLIC_")!;
    expect(resolveFinding(rule, expo, "pl").what).toContain("Dokumentacja Expo");
  });

  it("keeps the Polish texts in Polish", () => {
    const pk = findings.find((f) => f.vars.provider === "private key")!;
    const r = resolveFinding(rule, pk, "pl");
    expect(r.rotate).toContain("w usłudze, która go wydała");
    expect(r.what).toContain("klucz prywatny");
  });
});

describe("public-env-secret: sample project", () => {
  it("the sample's .env.local triggers this rule once", () => {
    const findings = scan(sampleProject(), { rules: [RULE] }).findings.filter((f) => f.file === ".env.local");
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", line: 4 });
    expect(findings[0]!.vars.variable).toBe("VITE_OPENAI_API_KEY");
  });

  it("the sample files trigger no other rule", () => {
    // The base sample's .gitignore, which doesn't ignore .env.local.
    const base = cleanSampleProject().map((file) => (file.path === ".gitignore" ? { ...file, content: "node_modules\ndist\n*.log\n" } : file));
    const project = [...base, ...sampleFiles(createFake(11))];
    for (const gitTracked of [null, new Set(project.map((f) => f.path))]) {
      const result = scan(project, { gitTracked });
      expect(result.findings.map((f) => f.ruleId)).toEqual([RULE]);
    }
  });
});
