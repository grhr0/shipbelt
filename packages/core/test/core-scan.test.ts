import { afterEach, describe, expect, it, vi } from "vitest";
import { RULES } from "../src/rules/index.js";
import { RULE_TIME_LIMIT_MS, scan } from "../src/scan.js";
import type { Rule, SourceFile } from "../src/types.js";
import { fake, findingsOf, VITE_PKG } from "./helpers.js";

const rule = (id: string): Rule => RULES.find((r) => r.id === id)!;

const OPEN_RULES: SourceFile = {
  path: "firestore.rules",
  content: "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}\n",
};
const LEAKED: SourceFile = { path: "src/lib/ai.ts", content: `export const key = "${fake.openai()}";\n` };

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe("scan: a check that fails", () => {
  it("reports a crash, masks the message, and still runs the other checks", () => {
    const key = fake.stripe();
    vi.spyOn(rule("hardcoded-secret"), "check").mockImplementation(() => {
      throw new SyntaxError(`Unexpected token in JSON at "${key}"`);
    });
    const result = scan([VITE_PKG, LEAKED, OPEN_RULES]);
    expect(result.errors).toEqual([{ ruleId: "hardcoded-secret", reason: "crash", message: expect.stringContaining("SyntaxError: Unexpected token") }]);
    expect(result.errors[0]!.message).not.toContain(key.slice(8, 24));
    expect(result.findings.map((f) => f.ruleId)).toEqual(["firebase-open-rules"]);
    expect(result.findings.some((f) => f.ruleId === "hardcoded-secret")).toBe(false);
  });

  it("stops a check that reads files after its time limit", () => {
    vi.useFakeTimers({ now: 0 });
    vi.spyOn(rule("supabase-rls"), "check").mockImplementation((ctx) => {
      vi.setSystemTime(RULE_TIME_LIMIT_MS + 1);
      return ctx.files.flatMap(() => []);
    });
    const result = scan([VITE_PKG, OPEN_RULES], { now: 0 });
    expect(result.errors).toEqual([{ ruleId: "supabase-rls", reason: "timeout", message: expect.any(String) }]);
    expect(result.findings.map((f) => f.ruleId)).toContain("firebase-open-rules");
  });

  it("has no errors on a normal scan", () => {
    expect(scan([VITE_PKG, LEAKED]).errors).toEqual([]);
  });
});

describe("scan: big files", () => {
  // sec-self-5: each finding's line used to be counted from the top of its file, and its
  // shipbelt-ignore check split the file again, so 40,000 findings in a 1 MB migration took
  // tens of seconds.
  it("places thousands of findings in one big file quickly", () => {
    const lines = Array.from({ length: 40_000 }, (_, i) => `create table public.t${i} (id int);`);
    const big: SourceFile = { path: "supabase/migrations/20250101000000_init.sql", content: lines.join("\n") + "\n" };
    vi.spyOn(rule("supabase-rls"), "check").mockImplementation((ctx) => {
      const file = ctx.files.find((f) => f.path === big.path)!;
      let index = 0;
      return lines.map((line) => {
        const finding = ctx.findingAt(file, index, { ruleId: "supabase-rls", severity: "warning", vars: {} });
        index += line.length + 1;
        return finding;
      });
    });
    const started = performance.now();
    const result = scan([big], { rules: ["supabase-rls"] });
    expect(performance.now() - started).toBeLessThan(3000);
    expect(result.findings).toHaveLength(40_000);
    expect(result.findings.at(-1)).toMatchObject({ line: 40_000, column: 1, excerpt: lines.at(-1) });
  });
});

describe("scan: options", () => {
  it("gives checks the time from options.now", () => {
    let seen = 0;
    vi.spyOn(rule("firebase-open-rules"), "check").mockImplementation((ctx) => {
      seen = ctx.now;
      return [];
    });
    scan([OPEN_RULES], { now: 1_234_567 });
    expect(seen).toBe(1_234_567);
  });

  // fp-config-1: git knows about .gitignore files above the scanned folder.
  describe("gitIgnored", () => {
    const seen = (options: Parameters<typeof scan>[1], files: SourceFile[], paths: string[]) => {
      let result: boolean[] = [];
      vi.spyOn(rule("env-file-exposed"), "check").mockImplementation((ctx) => {
        result = paths.map((p) => ctx.isGitIgnored(p));
        return [];
      });
      scan(files, options);
      return result;
    };

    it("takes git's list of files and folders over the scanned .gitignore", () => {
      const files = [{ path: ".gitignore", content: "dist/\n" }];
      const paths = [".env", ".env.local", "secrets/prod.env", "secretsx/a", "dist/index.js", "a/b/.env"];
      expect(seen({ gitIgnored: new Set([".env", "secrets/", "a/b/.env"]) }, files, paths)).toEqual([true, false, true, false, false, true]);
    });

    it("reads the scanned .gitignore files when git gave no list", () => {
      const files = [{ path: ".gitignore", content: ".env*\n" }, { path: "apps/web/.gitignore", content: "!.env.example\n" }];
      expect(seen({ gitIgnored: null }, files, [".env", "apps/web/.env.local", "apps/web/.env.example", "src/a.ts"])).toEqual([true, true, false, false]);
    });

    it("stops the .env warning when git ignores the file from a parent folder", () => {
      const env: SourceFile = { path: ".env", content: `OPENAI_API_KEY=${fake.openai()}\n` };
      expect(findingsOf("env-file-exposed", [env], { gitTracked: new Set() })).toHaveLength(1);
      expect(findingsOf("env-file-exposed", [env], { gitTracked: new Set(), gitIgnored: new Set([".env"]) })).toEqual([]);
    });
  });
});

describe("scan: .shipbeltignore", () => {
  const legacy: SourceFile = { path: "apps/web/legacy/old.ts", content: `export const key = "${fake.openai()}";\n` };

  // fp-config-11: like .gitignore, a nested file applies to the folder it is in.
  it("honours .shipbeltignore files in subfolders, relative to their folder", () => {
    const files = [legacy, { path: "apps/web/.shipbeltignore", content: "legacy/\n" }];
    const result = scan(files);
    expect(result.findings).toEqual([]);
    expect(result.stats.filesSkipped).toBe(1);
  });

  it("lets a deeper .shipbeltignore bring a file back, but not out of an ignored folder", () => {
    const files = [legacy, { path: ".shipbeltignore", content: "apps/web/legacy/\n" }, { path: "apps/web/.shipbeltignore", content: "!legacy/old.ts\n" }];
    // Like git: a file inside an ignored folder can't be brought back, so the root rule wins here.
    expect(scan(files).findings).toEqual([]);
    const byFile = [legacy, { path: ".shipbeltignore", content: "apps/web/legacy/*.ts\n" }, { path: "apps/web/.shipbeltignore", content: "!legacy/old.ts\n" }];
    expect(scan(byFile).findings.map((f) => f.file)).toEqual(["apps/web/legacy/old.ts"]);
  });
});

describe("scan: duplicates", () => {
  it("keeps two policies on one line apart", () => {
    const sql = `create table public.tasks (id int);\nalter table public.tasks enable row level security;\ncreate policy a on public.tasks for update using (true); create policy b on public.tasks for delete using (true);\n`;
    const findings = findingsOf("supabase-rls", [{ path: "supabase/migrations/20260101000000_init.sql", content: sql }]);
    expect(findings.map((f) => f.vars.policy)).toEqual(["a", "b"]);
  });

  // dedupe-drops-firebase-paths: a compact database.rules.json names each open path.
  it("keeps two open Firebase paths on one line apart", () => {
    const rules = { rules: { users: { ".read": true, ".write": true }, orders: { ".read": true, ".write": true } } };
    const oneLine = findingsOf("firebase-open-rules", [{ path: "database.rules.json", content: JSON.stringify(rules) + "\n" }]);
    const pretty = findingsOf("firebase-open-rules", [{ path: "database.rules.json", content: JSON.stringify(rules, null, 2) + "\n" }]);
    expect(oneLine.map((f) => [f.variant, f.vars.path])).toEqual(pretty.map((f) => [f.variant, f.vars.path]));
    expect(oneLine.map((f) => f.vars.path)).toEqual(["`/users`", "`/orders`"]);
  });
});

// env-parser-bom-and-colon: dotenv (Vite, Next.js) loads both forms, so a key in them still counts.
describe("scan: .env files that dotenv reads", () => {
  it.each([
    ["with a byte order mark", (key: string) => `\uFEFFOPENAI_API_KEY=${key}\nAPP_NAME=demo\n`],
    ["with `NAME: value` lines", (key: string) => `OPENAI_API_KEY: ${key}\nAPP_NAME: demo\n`],
  ])("reports a committed key in a file %s", (_what, content) => {
    const env = { path: ".env", content: content(fake.openai()) };
    const findings = scan([VITE_PKG, env], { gitTracked: new Set([".env"]), rules: ["env-file-exposed"] }).findings;
    expect(findings.map((f) => [f.ruleId, f.severity, f.line])).toEqual([["env-file-exposed", "critical", 1]]);
  });

  it.each([
    ["with a byte order mark", (key: string) => `\uFEFFVITE_OPENAI_API_KEY=${key}\n`],
    ["with `NAME: value` lines", (key: string) => `VITE_OPENAI_API_KEY: ${key}\n`],
  ])("reports a key in a public variable of a file %s", (_what, content) => {
    const key = fake.openai();
    const env = { path: ".env", content: content(key) };
    const findings = scan([VITE_PKG, env], { gitTracked: null, rules: ["public-env-secret"] }).findings;
    expect(findings.map((f) => [f.ruleId, f.severity, f.line])).toEqual([["public-env-secret", "critical", 1]]);
    expect(findings[0]!.excerpt).not.toContain(key.slice(12, 24));
  });
});

describe("scan: where code runs, end to end", () => {
  const EXPO: SourceFile = {
    path: "package.json",
    content: JSON.stringify({ dependencies: { expo: "^54.0.0", "expo-router": "^6.0.0", react: "19.1.0", "react-native": "0.81.0", openai: "^6.0.0" } }),
  };

  // fp-secrets-3 / fn-evasion-12: Expo API routes are shipbelt's own advice for keeping keys secret.
  it("does not report an Expo API route that reads the key from the server's environment", () => {
    const route = `import OpenAI from "openai";\nconst client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\nexport async function POST(req: Request) {\n  return Response.json(await client.responses.create({ model: "gpt-5", input: "x" }));\n}\n`;
    expect(scan([EXPO, { path: "app/api/chat+api.ts", content: route }]).findings).toEqual([]);
  });

  it("words a key hardcoded in an Expo API route as server code", () => {
    const findings = scan([EXPO, { path: "app/api/chat+api.ts", content: `const client = new OpenAI({ apiKey: "${fake.openai()}" });\n` }]).findings;
    expect(findings.map((f) => [f.ruleId, f.severity, f.variant])).toEqual([["hardcoded-secret", "warning", "server"]]);
  });

  // fn-evasion-4: a static site's scripts/ folder is loaded by the page.
  it("treats a script that index.html loads as browser code", () => {
    const files = [
      { path: "index.html", content: '<!doctype html>\n<script src="scripts/app.js"></script>\n' },
      { path: "scripts/app.js", content: `const OPENAI_API_KEY = "${fake.openai()}";\nfetch("https://api.openai.com/v1/chat/completions", { headers: { Authorization: "Bearer " + OPENAI_API_KEY } });\n` },
    ];
    const findings = scan(files).findings;
    expect(findings.map((f) => [f.ruleId, f.severity])).toEqual([
      ["hardcoded-secret", "critical"],
      ["llm-key-in-browser", "critical"],
    ]);
  });

  // fp-config-5: Google Cloud's env-vars file and JSON are not dotenv, but keys in them still count.
  it.each([
    [".env.yaml", `OPENAI_API_KEY: ${fake.openai()}\n`],
    [".env.json", `{ "STRIPE_SECRET_KEY": "${fake.stripe()}" }\n`],
  ])("reports a key in %s", (path, content) => {
    expect(scan([{ path, content }]).findings.map((f) => f.ruleId)).toEqual(["hardcoded-secret"]);
  });

  // fp-secrets-9: a private key pasted over several lines of an .env file.
  it("reads a multi-line private key in a public variable", () => {
    const env = { path: ".env", content: `VITE_APP_NAME=Tasks\nVITE_FIREBASE_PRIVATE_KEY="${fake.privateKey()}"\nVITE_SUPABASE_URL=https://abc.supabase.co\n` };
    const findings = scan([VITE_PKG, env], { gitTracked: null, rules: ["public-env-secret"] }).findings;
    expect(findings.map((f) => [f.ruleId, f.severity, f.line])).toEqual([["public-env-secret", "critical", 2]]);
    expect(findings[0]!.excerpt).not.toMatch(/[A-Za-z0-9+/]{30}/);
  });

  // fn-evasion-7: components of SvelteKit and Vue CLI apps always run in the browser.
  it.each([
    [
      "SvelteKit",
      { "@sveltejs/kit": "^2.0.0", svelte: "^5.0.0" },
      "src/routes/+page.svelte",
      '<script>\n  import { env } from "$env/dynamic/public";\n  const ask = (q) => fetch("https://api.openai.com/v1/chat/completions", { headers: { Authorization: `Bearer ${env.PUBLIC_OPENAI_KEY}` } });\n</script>\n',
    ],
    [
      "Vue CLI",
      { vue: "^3.0.0", "@vue/cli-service": "^5.0.0" },
      "src/components/Chat.vue",
      '<script>\nexport default { methods: { ask(q) { return fetch("https://api.openai.com/v1/chat/completions", { headers: { Authorization: "Bearer " + process.env.VUE_APP_OPENAI_API_KEY } }); } } };\n</script>\n',
    ],
  ])("reports a direct AI call from a %s component as critical", (_name, dependencies, path, content) => {
    const files = [{ path: "package.json", content: JSON.stringify({ dependencies }) }, { path, content }];
    const findings = scan(files, { gitTracked: null, rules: ["llm-key-in-browser"] }).findings;
    expect(findings.map((f) => [f.ruleId, f.severity, f.file])).toEqual([["llm-key-in-browser", "critical", path]]);
  });

  // fp-config-12: a Python virtual environment named env/ is not the app.
  it("skips installed Python packages", () => {
    const result = scan([{ path: "env/lib/python3.12/site-packages/stripe/_client.py", content: `api_key = "${fake.stripe()}"\n` }]);
    expect(result.findings).toEqual([]);
    expect(result.stats.filesSkipped).toBe(1);
  });
});
