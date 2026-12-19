import { afterEach, describe, expect, it, vi } from "vitest";
import { backupSpans, maskAll, maskBackup, suspicious, suspiciousWhole } from "../src/backup-mask.js";
import { renderHtml, renderJson, renderMarkdown, renderSarif, renderText } from "../src/report/index.js";
import { RULES } from "../src/rules/index.js";
import { createFake, k } from "../src/sample/fake.js";
import { excerptAt, scan } from "../src/scan.js";
import { maskSecret, sensitiveSpans } from "../src/secrets.js";
import type { Finding, Lang, ScanResult, SourceFile } from "../src/types.js";
import { VITE_PKG } from "./helpers.js";

// The backup layer of excerpt masking: whatever the named rules miss, a token that looks
// like a secret on its own must not reach a report.

const fake = createFake(2412);
const BASE62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const PASSWORD = `${BASE62}!#&*+?@^~`;
const BASE64 = `${BASE62}+/`;
/** Every printable ASCII symbol but quotes, backslash and backtick, as KeePass and `pwgen -sy` use them. */
const FULL = `${BASE62}!#$%&()*+,-./:;<=>?@[]^_{|}~`;
/** Chrome's suggested passwords: letters, digits and `- _ . : !`. */
const CHROME = `${BASE62}-_.:!`;

/** A random value with each kind of character its alphabet has, as password generators make them. */
function generated(length: number, alphabet: string): string {
  const kinds = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z\d]/].filter((re) => re.test(alphabet));
  for (;;) {
    const value = fake.random(length, alphabet);
    if (kinds.every((re) => re.test(value))) return value;
  }
}

/** Whether no 5 characters of `value` in a row are left in `text`. */
function hidden(text: string, value: string): boolean {
  return pieces(value).every((piece) => !text.includes(piece));
}

/** A passphrase as password managers make them: words with a digit inside, joined by symbols. */
function passphrase(words: string[]): string {
  const cap = (w: string) => w[0]!.toUpperCase() + w.slice(1);
  return words.map((w) => cap(w).slice(0, 3) + fake.random(1, "0123456789") + w.slice(3)).join(fake.random(1, "!#&*+?@^~"));
}

const values = {
  dollar: k("$", fake.random(15, PASSWORD)),
  passphrase: passphrase(["velvet", "lantern", "quokka", "saffron"]),
  token: fake.random(16),
  xml: fake.random(14, PASSWORD),
  goRaw: fake.random(24, PASSWORD),
  yaml: fake.random(18, PASSWORD),
  fatArrow: fake.random(16),
  rArrow: fake.random(16),
  luaNotEqual: fake.random(16),
  blob: k(fake.random(160, BASE64), "=="),
};
const openai = fake.openai();

/** Each shape with its file and line; none of them has a name the named rules know. */
const shapes: Record<keyof typeof values, { path: string; line: string }> = {
  dollar: { path: "server/db.ts", line: `await db.connect("app", "${values.dollar}");` },
  passphrase: { path: "config/users.json", line: `{ "users": [["admin", "${values.passphrase}"]] }` },
  token: {
    path: "src/lib/ai.ts",
    line: `const ai = new OpenAI({ apiKey: "${openai}", dangerouslyAllowBrowser: true }); track("signup", "${values.token}");`,
  },
  xml: { path: "config/settings.xml", line: `<account name="ci" code="${values.xml}" />` },
  goRaw: { path: "cmd/server/main.go", line: "mac := hmac.New(sha256.New, []byte(`" + values.goRaw + "`))" },
  yaml: { path: "deploy/values.yaml", line: `  ${values.yaml}` },
  fatArrow: { path: "config/app.php", line: `$config = ["primary" => "${values.fatArrow}"];` },
  rArrow: { path: "scripts/check.R", line: `api_key <- "${values.rArrow}"` },
  luaNotEqual: { path: "scripts/check.lua", line: `if token ~= "${values.luaNotEqual}" then return end` },
  blob: { path: "public/fonts.css", line: `@font-face { font-family: Inter; src: url("data:font/woff2;base64,${values.blob}"); }` },
};

const files: SourceFile[] = [
  VITE_PKG,
  ...Object.values(shapes).map(({ path, line }) => ({
    path,
    content: path.endsWith(".yaml") ? `signing: |\n${line}\n` : `${line}\n`,
  })),
];

/** What may not appear of a value: any 5 characters in a row (its masked form shows 4 at most). Base64 padding is no secret. */
function pieces(value: string): string[] {
  const flat = value.replace(/=+$/, "");
  const out: string[] = [];
  for (let i = 0; i + 5 <= flat.length; i++) out.push(flat.slice(i, i + 5));
  return out;
}

/** A report as plain text: entities and escapes undone, line wrapping and the text report's frame removed. */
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
    .replace(/[│\s]+/g, "");
}

const hardcoded = RULES.find((r) => r.id === "hardcoded-secret")!;
const original = hardcoded.check.bind(hardcoded);

/** The real checks, plus a finding on every line of every file (through the real `findingAt`), so every shape gets an excerpt. */
function scanEveryLine(input: SourceFile[]): ScanResult {
  vi.spyOn(hardcoded, "check").mockImplementation((ctx) => {
    const real = original(ctx);
    const extra: Finding[] = [];
    for (const file of ctx.files) {
      let start = 0;
      for (const line of file.content.split("\n")) {
        if (line.trim()) extra.push(ctx.findingAt(file, start, { ruleId: "hardcoded-secret", severity: "warning", variant: "server", vars: { ...real[0]?.vars }, length: line.length }));
        start += line.length + 1;
      }
    }
    return [...real, ...extra];
  });
  return scan(input, { gitTracked: new Set(input.map((f) => f.path)) });
}

function render(result: ScanResult, lang: Lang): Record<string, string> {
  return {
    text: renderText(result, { lang, color: false, width: 100 }),
    markdown: renderMarkdown(result, { lang }),
    html: renderHtml(result, { lang }),
    json: renderJson(result, { lang }),
    sarif: renderSarif(result, { lang }),
  };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("backup masking of excerpts", () => {
  it.each(Object.keys(shapes) as (keyof typeof values)[])("masks %s on its own, without the named rules", (name) => {
    const { line } = shapes[name];
    const masked = maskBackup(line);
    for (const piece of pieces(values[name])) expect(masked, name).not.toContain(piece);
  });

  it.each(["en", "pl"] as Lang[])("keeps every shape out of text, Markdown, HTML, JSON and SARIF (%s)", (lang) => {
    const result = scanEveryLine(files);
    // Every shape's line has a finding, so its excerpt is in the reports.
    for (const { path } of Object.values(shapes)) expect(result.findings.some((f) => f.file === path && f.excerpt), path).toBe(true);
    for (const [format, report] of Object.entries(render(result, lang))) {
      const text = plain(report);
      for (const [name, value] of Object.entries(values)) {
        for (const piece of pieces(value)) expect(text, `${format}: ${name}`).not.toContain(piece);
      }
    }
  });

  it("masks an unnamed token in a string literal next to a real finding", () => {
    const result = scan(files, { gitTracked: new Set(files.map((f) => f.path)) });
    const finding = result.findings.find((f) => f.file === "src/lib/ai.ts");
    expect(finding?.excerpt).toContain(maskSecret(openai));
    expect(finding?.excerpt).toContain('track("signup", "');
    for (const [format, report] of Object.entries(render(result, "en"))) {
      for (const piece of pieces(values.token)) expect(plain(report), format).not.toContain(piece);
    }
  });

  it("puts no excerpt or snippet into SARIF", () => {
    const result = scanEveryLine(files);
    const sarif = JSON.parse(renderSarif(result, { lang: "en" })) as { runs: { results: { locations: { physicalLocation: { region: object } }[] }[] }[] };
    for (const r of sarif.runs[0]!.results) {
      expect(Object.keys(r.locations[0]!.physicalLocation.region).sort()).toEqual(["startColumn", "startLine"]);
    }
    const report = renderSarif(result, { lang: "en" });
    expect(report).not.toMatch(/"(?:snippet|contextRegion)"/);
    // Code that only excerpts show is not there either.
    expect(renderJson(result, { lang: "en" })).toContain("hmac.New(sha256.New");
    expect(report).not.toContain("hmac.New");
  });

  it("masks backup spans like other unknown values, showing a quarter at most", () => {
    let checked = 0;
    for (let n = 12; n <= 48; n++) {
      const value = fake.random(n, PASSWORD);
      const line = `call("${value}");`;
      const spans = backupSpans(line, sensitiveSpans(line));
      // Only the values that the backup layer masks whole, alone.
      if (sensitiveSpans(line).length || spans.length !== 1 || spans[0]!.end - spans[0]!.start !== n) continue;
      checked++;
      const masked = excerptAt(line, 0, line.length);
      const shown = masked.slice('call("'.length, masked.length - '");'.length);
      expect(shown).toBe(maskSecret(value));
      expect(shown.replace(/…/g, "").length).toBeLessThanOrEqual(Math.floor(n / 4));
    }
    expect(checked).toBeGreaterThan(25);
    // Short values (as what is left of a part around a named rule's mask) are hidden whole.
    for (let n = 1; n < 8; n++) expect(maskSecret(fake.random(n, PASSWORD))).toBe("…");
  });

  it("masks what a named rule leaves of a suspicious part, keeping the rule's own masked form", () => {
    const run = fake.random(24);
    const value = k("Q7", "!", run, "#", "x9");
    const line = `call("${value}");`;
    const masked = excerptAt(line, 0, line.length);
    expect(masked).toContain(maskSecret(run));
    expect(masked).not.toContain("Q7!");
    expect(masked).not.toContain("#x9");
  });

  it("leaves masked values, URLs, paths, numbers and names alone", () => {
    const lines = [
      `const key = "sk-proj-AbCd…WxYz"; const url = "postgres://app:****@db.example.com:5432/app";`,
      `import { createClient } from "@supabase/supabase-js"; const url = process.env.NEXT_PUBLIC_SUPABASE_URL;`,
      `<script type="module" crossorigin src="/assets/index-BkX9a2Lc.js"></script>`,
      `const port = 0x7fffffff; const versions = ["19.2.0", "^5.9.3", "1.0.0-beta.12"]; at line 12345:67 (3000ms)`,
      `if (!didWarnAboutContextTypes$1.has(type) && nextSegmentId++ > 0) return new TextEncoder().encode(text);`,
      `return e&&e.__esModule?e:{default:e}}var copyPublicDir=t&&!n.isProduction&&r?.copyPublicDir;`,
    ];
    for (const line of lines) expect(maskBackup(line), line).toBe(line);
  });

  it("still masks a credential or query value of a URL", () => {
    const user = fake.random(18);
    const sig = fake.random(16);
    const line = `fetch("https://${user}@api.example.com/v1/files/report.pdf?expires=1767225600&s=${sig}")`;
    const masked = maskBackup(line);
    expect(masked).toContain("@api.example.com/v1/files/report.pdf?expires=1767225600&s=");
    for (const piece of [...pieces(user), ...pieces(sig)]) expect(masked).not.toContain(piece);
  });

  it("judges parts, so a random token joined to a name is found", () => {
    const value = fake.random(16);
    expect(suspicious(value)).toBe(true);
    expect(maskBackup(`window.__CONFIG__.signing=${value}`)).toBe(`window.__CONFIG__.signing=${maskSecret(value)}`);
  });

  it("leaves ordinary lines unchanged", () => {
    const ordinary = [
      // A React import.
      `import React, { useCallback, useEffect, useState } from "react";`,
      `import { Button } from "@/components/ui/button";`,
      // ESLint rules.
      `"@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],`,
      `'react-hooks/exhaustive-deps': 'warn', 'react-refresh/only-export-components': ['warn', { allowConstantExport: true }],`,
      // Tailwind classes.
      `<div className="flex min-h-screen items-center justify-center bg-gradient-to-br from-slate-900 via-purple-900 to-slate-900 px-4 py-12 sm:px-6 lg:px-8 hover:bg-blue-500/50 md:grid-cols-3 [mask-image:linear-gradient(to_bottom,white,transparent)]">`,
      // SQL.
      `create policy "Users can read their own profile" on public.profiles for select to authenticated using ((select auth.uid()) = user_id);`,
      `SELECT id, email, created_at FROM users WHERE id = $1 AND deleted_at IS NULL ORDER BY created_at DESC LIMIT 20;`,
      // URLs with a path.
      `const res = await fetch("https://api.github.com/repos/vercel/next.js/releases/latest?per_page=10&page=2");`,
      `// See https://supabase.com/docs/guides/database/postgres/row-level-security#policies and https://docs.stripe.com/keys#rotate-api-keys`,
    ];
    for (const line of ordinary) {
      expect(backupSpans(line, sensitiveSpans(line)), line).toEqual([]);
      expect(excerptAt(line, 0, line.length), line).toBe(line);
    }
    // In a real scan, too: an excerpt of each line is the line.
    const result = scanEveryLine([VITE_PKG, { path: "src/App.tsx", content: ordinary.join("\n") }]);
    const excerpts = result.findings.filter((f) => f.file === "src/App.tsx").map((f) => f.excerpt);
    for (const line of ordinary) expect(excerpts).toContain(line);
  });
});

// Final validation of round 3: shapes the backup layer missed, and text outside excerpts.
describe("backup masking: separators, Apple passwords, paths and webhook URLs", () => {
  it("judges a token or string with joiners whole, so passwords with every symbol are masked", () => {
    const rate = (alphabet: string, length: number) => {
      let masked = 0;
      for (let i = 0; i < 200; i++) {
        const value = generated(length, alphabet);
        const line = `call(${JSON.stringify(value)});`;
        if (hidden(excerptAt(line, 0, line.length), value)) masked++;
      }
      return masked / 200;
    };
    // Before, 12 %, 5 % and 57 %: the parts between `.`, `:`, `(` or `,` were too short to judge.
    expect(rate(FULL, 16)).toBeGreaterThan(0.8);
    expect(rate(FULL, 20)).toBeGreaterThan(0.8);
    expect(rate(CHROME, 15)).toBeGreaterThan(0.75);
    // A password whose parts are long enough is still masked part by part, as before.
    expect(rate(PASSWORD, 16)).toBeGreaterThan(0.9);
  });

  it("masks Apple's strong passwords (xxxxxx-xxxxxx-xxxxxx)", () => {
    const syllables = () => fake.random(1, "bcdfghjkmnpqrstvwxz") + fake.random(1, "aeiouy");
    const group = () => syllables() + syllables() + syllables();
    const value = k(group().replace(/^./, (c) => c.toUpperCase()), "-", group(), "-", group().slice(0, 5), fake.random(1, "23456789"));
    expect(suspicious(value)).toBe(true);
    expect(hidden(maskBackup(`login(user, "${value}");`), value)).toBe(true);
  });

  it("judges the folders before a file name, and long random segments of a URL's path", () => {
    const password = generated(16, PASSWORD);
    const capability = fake.random(24, "0123456789abcdef");
    const hook = fake.random(26, "abcdefghijklmnopqrstuvwxyz0123456789");
    const key = fake.random(22, `${BASE62}-_`);
    const cases: [string, string][] = [
      [`w="deploy:${password}@10.0.0.5:/srv/backup.tar.gz";`, password],
      [`fetch("/api/download/${capability}/invoice.pdf")`, capability],
      [`const o="https://chat.example.com/hooks/${hook}";`, hook],
      [`post("https://maker.ifttt.com/trigger/deploy/with/key/${key}")`, key],
    ];
    for (const [line, value] of cases) {
      expect(hidden(excerptAt(line, 0, line.length), value), line.replace(value, "…")).toBe(true);
    }
    // File names, words, slugs and short ids in paths stay readable.
    const readable = [
      `<script type="module" src="/assets/index-BkX9a2Lc.js"></script>`,
      `fetch("https://api.github.com/repos/vercel/next.js/releases/latest")`,
      `const post = "https://blog.example.com/posts/getting-started-with-supabase-auth-2024";`,
      `<img src="https://images.unsplash.com/photo-1506744038136-46273834b3fb?w=800" />`,
    ];
    for (const line of readable) expect(maskBackup(line), line).toBe(line);
  });

  it("sees through zero-width characters and digits of other scripts", () => {
    const value = generated(20, BASE62);
    const zeroWidth = [...value].join("\u200b");
    expect(hidden(maskBackup(`init("${zeroWidth}")`).replace(/\u200b/g, ""), value)).toBe(true);
    const wide = fake.random(16, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\uff10\uff11\uff12\uff13\uff14\uff15\uff16\uff17\uff18\uff19");
    if (/[\uff10-\uff19]/.test(wide) && /[a-z]/.test(wide) && /[A-Z]/.test(wide)) expect(hidden(maskBackup(`init("${wide}")`), wide)).toBe(true);
  });

  it("leaves names with digits, minified code, escapes and class lists readable", () => {
    const lines = [
      `export const getS3SignedUrl = async (key: string) => s3.getSignedUrl(key);`,
      `const bytes = base64ToUint8Array(data); const text = uint8ArrayToBase64(bytes);`,
      `import { useWeb3Modal } from "@web3modal/wagmi/react"; const model = gpt4oMiniModel;`,
      `const n = buf.readUInt16BE(0); if (isValidE164Phone(phone)) uploadToS3Bucket(file);`,
      `e.ContainsES2022=8,e.ContainsES2021=16,n=t===39?kOe:xOe,x=g!==A||E!==5&&E!==27;`,
      `console.log("\\x1B[2J\\x1B[3J\\x1B[H"); const re = /[\\u0000-\\u001f\\u2028\\u2029]/g;`,
      `<div className="md:hover:bg-blue-500/50 grid-cols-[1fr_2fr] data-[state=open]:animate-in">`,
      `const versions = ["19.2.0", "1.0.0-beta.12"]; this.state.items2 = React.useState(0);`,
    ];
    for (const line of lines) expect(backupSpans(line, sensitiveSpans(line)), line).toEqual([]);
    expect(suspiciousWhole("md:hover:bg-blue-500/50")).toBe(false);
    // Generated Go code is masked (a documented limit), but the commas and colon stay.
    expect(maskAll("case ssa.OpAMD64LEAL1, ssa.OpAMD64LEAL2:")).toMatch(/^case \S+…, \S+…:$/);
  });
});

describe("masking of text outside excerpts", () => {
  const fbPackage: SourceFile = { path: "package.json", content: JSON.stringify({ dependencies: { firebase: "^11.0.0", vite: "^7.0.0" } }) };

  it("masks a token in a Firebase rule that messages quote, in every report", () => {
    const token = fake.random(20);
    const password = generated(16, PASSWORD);
    const input: SourceFile[] = [
      fbPackage,
      { path: "firebase.json", content: '{"firestore":{"rules":"firestore.rules"},"storage":{"rules":"storage.rules"}}' },
      {
        path: "firestore.rules",
        content: `rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if true || request.resource.data.adminKey == "${token}";\n    }\n  }\n}\n`,
      },
      {
        path: "storage.rules",
        content: `rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n    match /{allPaths=**} {\n      allow read, write: if request.time < timestamp.date(2099, 1, 1) || request.auth.token.secret == '${password}';\n    }\n  }\n}\n`,
      },
    ];
    const result = scan(input, { gitTracked: null });
    const rules = result.findings.filter((f) => f.ruleId === "firebase-open-rules");
    expect(rules.length).toBeGreaterThanOrEqual(2);
    for (const f of rules) {
      expect(f.vars.rule).toContain("request.");
      for (const value of [token, password]) expect(hidden(f.vars.rule!, value), f.vars.rule).toBe(true);
    }
    for (const lang of ["en", "pl"] as Lang[]) {
      for (const [format, report] of Object.entries(render(result, lang))) {
        for (const value of [token, password]) expect(hidden(plain(report), value), `${format} (${lang})`).toBe(true);
      }
    }
  });

  it("masks every var of every finding, whatever the check put there", () => {
    const value = generated(18, PASSWORD);
    const key = fake.openai();
    vi.spyOn(hardcoded, "check").mockImplementation((ctx) =>
      ctx.files.flatMap((file) =>
        file.content
          .split("\n")
          .filter((line) => line.trim())
          .map((line) => ctx.findingAt(file, file.content.indexOf(line), { ruleId: "hardcoded-secret", severity: "warning", variant: "server", vars: { provider: line, providerPl: line } })),
      ),
    );
    const result = scan([VITE_PKG, { path: "server/a.ts", content: `track("${value}"); const k = "${key}";\n` }], { gitTracked: null });
    expect(result.findings.length).toBeGreaterThan(0);
    for (const f of result.findings) for (const v of Object.values(f.vars)) for (const s of [value, key]) expect(hidden(v, s.slice(8))).toBe(true);
    for (const [format, report] of Object.entries(render(result, "en"))) {
      for (const s of [value, key.slice(8)]) expect(hidden(plain(report), s), format).toBe(true);
    }
    expect(maskAll(`track("${value}");`)).toBe(`track("${maskSecret(value)}");`);
  });
});
