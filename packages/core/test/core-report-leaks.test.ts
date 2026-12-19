import { afterEach, describe, expect, it, vi } from "vitest";
import { renderHtml, renderJson, renderMarkdown, renderSarif, renderText } from "../src/report/index.js";
import { RULES } from "../src/rules/index.js";
import { k } from "../src/sample/fake.js";
import { scan } from "../src/scan.js";
import type { Finding, Lang, ScanResult, SourceFile } from "../src/types.js";
import { fake } from "./helpers.js";

// core-leak-url-password and core-leak-bare-values-non-config: no report format may show more
// of a secret than its masked form, whichever file holds it and whatever its line looks like.

const key = fake.openai();
const secrets = {
  /** Passwords of connection URLs: a raw "@", a raw "#", a word from the docs, random characters. */
  urlAt: k("Kx9", "@vT2qLm", "!8rWz"),
  urlHash: k("Qw8#", "zR4tYp", "2Lk"),
  urlWord: k("Summer", "1234567", "Zq!"),
  urlRandom: fake.random(17),
  /** Short secret-named values that look like nothing in particular. */
  dbPassword: fake.random(16),
  jwtSecret: fake.random(18),
  npmToken: fake.random(15),
  phrase: k("correct horse ", fake.random(9)),
  key: key.slice(8),
};

const schemes = ["postgres", "postgresql", "mysql", "mongodb", "mongodb+srv", "redis", "rediss", "amqp"];

const files: SourceFile[] = [
  {
    path: "package.json",
    content: JSON.stringify(
      {
        dependencies: { next: "^16.0.0", react: "^19.0.0", postgres: "^3.4.0" },
        scripts: { start: `OPENAI_API_KEY=${key} DB_PASSWORD=${secrets.dbPassword} node server.js` },
      },
      null,
      2,
    ),
  },
  {
    path: "src/lib/db.ts",
    content: [
      'import postgres from "postgres";',
      `export const sql = postgres(process.env.NEXT_PUBLIC_DATABASE_URL || "postgresql://postgres:${secrets.urlAt}@db.abcdefghijklmnopqrst.supabase.co:5432/postgres");`,
      `export const replica = postgres(process.env.NEXT_PUBLIC_POSTGRES_URL || "postgresql://postgres:${secrets.urlWord}@db.abcdefghijklmnopqrst.supabase.co:6543/postgres");`,
      ...schemes.map((s, i) => `export const db${i} = "${s}://app:${[secrets.urlAt, secrets.urlHash, secrets.urlWord, secrets.urlRandom][i % 4]}@db.example.com:5432/app"; const ai${i} = "${key}";`),
      `const jdbc = "jdbc:postgresql://db.example.com/app?user=app&password=${secrets.dbPassword}"; const ai = "${key}";`,
    ].join("\n"),
  },
  {
    path: "Dockerfile",
    content: [
      "FROM node:22-alpine",
      `ENV NODE_ENV=production OPENAI_API_KEY=${key} DB_PASSWORD=${secrets.dbPassword} JWT_SECRET=${secrets.jwtSecret}`,
      `ENV DB_PASSWORD ${secrets.dbPassword}`,
      `ARG JWT_SECRET=${secrets.jwtSecret}`,
      'CMD ["node", "server.js"]',
    ].join("\n"),
  },
  { path: "deploy.sh", content: `#!/bin/sh\nexport OPENAI_API_KEY=${key} DB_PASSWORD=${secrets.dbPassword}\nJWT_SECRET=${secrets.jwtSecret} node server.js\n` },
  {
    path: "docker-compose.yml",
    content: [
      "services:",
      "  api:",
      "    environment:",
      `      - OPENAI_API_KEY=${key}`,
      `      - DB_PASSWORD=${secrets.dbPassword}`,
      "  db:",
      "    environment:",
      `      POSTGRES_PASSWORD: ${secrets.dbPassword}`,
      `      JWT_SECRET: \${JWT_SECRET:-${secrets.jwtSecret}}`,
      `      DATABASE_URL: postgres://app:${secrets.urlHash}@db:5432/app`,
      `  worker: { environment: { DB_PASSWORD: ${secrets.dbPassword}, KEY: ${key} } }`,
    ].join("\n"),
  },
  {
    path: ".github/workflows/ci.yml",
    content: [
      "jobs:",
      "  test:",
      "    env:",
      `      OPENAI_API_KEY: ${key}`,
      `      DB_PASSWORD: ${secrets.phrase}`,
      "    steps:",
      `      - run: OPENAI_API_KEY=${key} JWT_SECRET=${secrets.jwtSecret} npm test`,
    ].join("\n"),
  },
  { path: ".npmrc", content: `//registry.npmjs.org/:_authToken=${secrets.npmToken}\n_auth=${secrets.npmToken}\n` },
  {
    path: ".env",
    content: `\uFEFFOPENAI_API_KEY=${key}\nDATABASE_URL=postgresql://postgres:${secrets.urlAt}@db.abcdefghijklmnopqrst.supabase.co:5432/postgres\nSESSION_SECRET: ${secrets.jwtSecret}\n`,
  },
  {
    path: "dist/assets/index-4f2a.js",
    content: `var a=1;${"x".repeat(300)};const c={password:"${secrets.dbPassword}",apiKey:"${key}"},d="redis://:${secrets.urlRandom}@cache.example.com:6379";${"y".repeat(300)}`,
  },
];

/** Every 5-character piece of a secret: more than its masked form ever shows in a row. */
function pieces(secret: string): string[] {
  const flat = secret.replace(/\s+/g, "");
  const out: string[] = [];
  for (let i = 0; i + 5 <= flat.length; i++) out.push(flat.slice(i, i + 5));
  return out;
}

/** A report as plain text: entities and escapes undone, line wrapping removed. */
function plain(report: string): string {
  return report
    .replace(/\\u([0-9a-f]{4})/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/&#x([0-9a-f]+);/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec: string) => String.fromCharCode(Number(dec)))
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/\\([^\w\s])/g, "$1")
    .replace(/\x1b\[[0-9;]*m/g, "")
    .replace(/\s+/g, "");
}

const hardcoded = RULES.find((r) => r.id === "hardcoded-secret")!;
const original = hardcoded.check.bind(hardcoded);

/**
 * The real checks, plus a finding on every line of every file: whichever check reports a
 * line in the future, its excerpt must not show a secret.
 */
function scanEveryLine(): ScanResult {
  vi.spyOn(hardcoded, "check").mockImplementation((ctx) => {
    const real = original(ctx);
    const extra: Finding[] = [];
    for (const file of ctx.files) {
      let start = 0;
      for (const line of file.content.split("\n")) {
        if (line.trim()) extra.push(ctx.findingAt(file, start, { ruleId: "hardcoded-secret", severity: "warning", variant: "server", vars: { ...real[0]!.vars }, length: line.length }));
        start += line.length + 1;
      }
    }
    return [...real, ...extra];
  });
  return scan(files, { gitTracked: new Set(files.map((f) => f.path)) });
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("reports never show a secret, in any format or language", () => {
  it("covers every file with findings and excerpts", () => {
    const result = scanEveryLine();
    for (const file of files) expect(result.findings.some((f) => f.file === file.path && f.excerpt), file.path).toBe(true);
    // The real checks report the lines of the reviewers' examples too.
    const real = scan(files, { gitTracked: new Set(files.map((f) => f.path)) }).findings.map((f) => `${f.ruleId} ${f.file}:${f.line}`);
    expect(real).toEqual(
      expect.arrayContaining(["hardcoded-secret Dockerfile:2", "hardcoded-secret deploy.sh:2", "public-env-secret src/lib/db.ts:2", "public-env-secret src/lib/db.ts:3"]),
    );
  });

  it.each(["en", "pl"] as Lang[])("in text, Markdown, HTML, JSON and SARIF (%s)", (lang) => {
    const result = scanEveryLine();
    const reports = {
      text: renderText(result, { lang, color: false, width: 100 }),
      markdown: renderMarkdown(result, { lang }),
      html: renderHtml(result, { lang }),
      json: renderJson(result, { lang }),
      sarif: renderSarif(result, { lang }),
    };
    for (const [format, report] of Object.entries(reports)) {
      const text = plain(report);
      for (const [name, secret] of Object.entries(secrets)) {
        for (const piece of pieces(secret)) expect(text, `${format}: ${name}`).not.toContain(piece);
      }
    }
    // The excerpts are there, with names and masked values.
    expect(plain(reports.json)).toContain(plain(`DB_PASSWORD=${secrets.dbPassword.slice(0, 2)}…`));
    expect(plain(reports.markdown)).toContain("postgresql://postgres:****@db.abcdefghijklmnopqrst");
  });
});
