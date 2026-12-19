import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { VERSION } from "../src/index.js";
import { SCRIPT, SCRIPT_HASH } from "../src/report/html.js";
import {
  countsPhrase,
  genericText,
  groupFindings,
  jsonReport,
  JSON_SCHEMA,
  mdCode,
  mdText,
  renderHtml,
  renderJson,
  renderMarkdown,
  renderSarif,
  renderText,
  genericRuleTitle,
  ruleSummary,
  sanitize,
  sarifReport,
  summaryLine,
  summarySentence,
  type UnreadFile,
} from "../src/report/index.js";
import { MANUAL_CHECKS } from "../src/i18n.js";
import { resolveFinding } from "../src/text.js";
import { ruleById } from "../src/rules/index.js";
import { RULES } from "../src/rules/index.js";
import { cleanSampleProject, createFake, sampleProject } from "../src/sample/index.js";
import { scan } from "../src/scan.js";
import type { ScanResult } from "../src/types.js";
import { fake, VITE_PKG } from "./helpers.js";

const vulnerable = scan(sampleProject());
const clean = scan(cleanSampleProject());

/** A project whose file name and line content try to break out of every format. */
const EVIL_NAME = "src/<img src=x onerror=alert(1)>.js";
const evilKey = fake.supabaseSecret();
const evil = scan([
  VITE_PKG,
  {
    path: EVIL_NAME,
    content: `const k = "${evilKey}"; // </script><script>alert(2)</script> \`\`\` [x](javascript:alert(3)) \u001b[31m\u202e\n`,
  },
]);

const ANSI = /\u001b\[/;

/** Four tables without Row Level Security in one long-named migration, and one in another file. */
const MIGRATION = "supabase/migrations/20260101000000_create_the_whole_app_schema_with_every_table.sql";
const repeated = scan([
  VITE_PKG,
  {
    path: MIGRATION,
    content: ["profiles", "projects", "tasks", "comments"].map((t) => `create table public.${t} (id bigint primary key);\n`).join("\n"),
  },
  { path: "supabase/migrations/20260201000000_more.sql", content: "create table public.invoices (id bigint primary key);\n" },
]);
const BIG_BUNDLE: UnreadFile[] = [{ path: "dist/assets/index-abc123.js", reason: "too-large" }];
/** The clean project as if one check had crashed. */
const crashed: ScanResult = { ...clean, errors: [{ ruleId: "supabase-rls", reason: "crash", message: "boom" }] };

describe("test fixtures", () => {
  it("the evil project has a finding in the evil file", () => {
    expect(evil.findings.length).toBeGreaterThan(0);
    expect(evil.findings[0]!.file).toBe(EVIL_NAME);
    expect(evil.findings[0]!.excerpt).toContain("</script>");
  });
  it("the sample project has findings", () => {
    expect(vulnerable.findings.length).toBeGreaterThan(0);
  });
});

describe("sanitize", () => {
  it("replaces control and bidi characters with a visible mark", () => {
    expect(sanitize("a\u001b[31mb\u202ec\u0000d")).toBe("a\uFFFD[31mb\uFFFDc\uFFFDd");
    expect(sanitize("tab\tand\nnewline")).toBe("tab and newline");
  });
});

describe("renderText", () => {
  it("has no colours unless asked, and colours when asked", () => {
    expect(renderText(vulnerable, { lang: "en", color: false })).not.toMatch(ANSI);
    expect(renderText(vulnerable, { lang: "en", color: true })).toMatch(ANSI);
  });

  it("lists critical findings before warnings, with location, texts and the generic prompt only", () => {
    const text = renderText(vulnerable, { lang: "en", color: false });
    const first = vulnerable.findings[0]!;
    expect(text).toContain(`${first.file}:${first.line}`);
    expect(text).toContain("What it means");
    expect(text).toContain("How to fix it");
    expect(text).toContain("Prompt for your AI tool");
    expect(text).toContain("--format html");
    const warning = text.indexOf("── Warnings");
    if (warning !== -1) expect(text.indexOf("── Critical problems")).toBeLessThan(warning);
    // Only the generic prompt: the builder and agent prompts are left to the HTML report.
    const resolvedAgentPrompt = jsonReport(vulnerable, { lang: "en" }).findings[0]!.prompts.agent;
    expect(text.replace(/\s+/g, " ")).not.toContain(resolvedAgentPrompt.replace(/\s+/g, " ").slice(0, 80));
  });

  it("wraps lines to the given width", () => {
    const text = renderText(vulnerable, { lang: "en", color: false, width: 60 });
    const tooLong = text.split("\n").filter((line) => line.length > 60 && / /.test(line.trim()) && !line.includes("─"));
    // Only single words longer than the width (URLs, paths) may overflow.
    for (const line of tooLong) expect(line.trim().split(" ").some((word) => word.length > 30)).toBe(true);
  });

  it("speaks Polish", () => {
    const text = renderText(vulnerable, { lang: "pl", color: false });
    expect(text).toContain("Co to znaczy");
    expect(text).toContain("Jak to naprawić");
    expect(text).toContain("Sprawdź to ręcznie");
    expect(text).toMatch(/Znaleziono \d+ (problem krytyczny|problemy krytyczne|problemów krytycznych)/);
  });

  it("neutralises terminal escapes and bidi overrides from the scanned project", () => {
    const text = renderText(evil, { lang: "en", color: false });
    expect(text).not.toMatch(ANSI);
    expect(text).not.toContain("\u202e");
    expect(text).not.toContain(evilKey);
  });

  it("says clearly when nothing was found", () => {
    const text = renderText(clean, { lang: "en", color: false });
    expect(text).toContain("No problems found");
    expect(text).toContain("Check these by hand");
    expect(text).not.toContain("Critical problems");
    expect(renderText(clean, { lang: "pl", color: false })).toContain("Nie znaleziono problemów");
  });

  it("has a one-line summary", () => {
    expect(summaryLine(clean, { lang: "en", color: false })).toMatch(/^✔ No problems found/);
    expect(summaryLine(vulnerable, { lang: "en", color: false })).toMatch(/^✖ Found \d+ critical/);
    expect(summaryLine(vulnerable, { lang: "en", color: false })).not.toContain("\n");
  });

  it("shows each repeated problem once, then lists the other places", () => {
    const text = renderText(repeated, { lang: "en", color: false, width: 80 });
    expect(text).toContain("(5)"); // the heading still counts every finding
    expect(text.match(/What it means/g)).toHaveLength(1);
    expect(text).toContain("Same problem in 4 more places");
    expect(text).toContain("supabase/migrations/20260201000000_more.sql:1");
    expect(text).toContain("create table public.invoices");
  });

  it("puts the rerun command on its own line, never wrapped", () => {
    const command = "npx shipbelt apps/a-very-long-folder-name/that-goes-on-and-on --lang pl --rules supabase-rls,env-file-exposed";
    const lines = renderText(vulnerable, { lang: "pl", color: false, width: 40, command }).split("\n");
    expect(lines).toContain(`    ${command}`);
    expect(lines).toContain(`    ${command} --format html --out raport-shipbelt.html`);
    expect(renderText(vulnerable, { lang: "en", color: false })).toContain("    npx shipbelt --format html --out shipbelt-report.html");
  });

  it("names files that weren't checked and checks that didn't finish, and never calls that a clean result", () => {
    const text = renderText(clean, { lang: "en", color: false, unread: BIG_BUNDLE });
    expect(text).toContain("Not checked:");
    expect(text).toContain("dist/assets/index-abc123.js (over 5 MB)");
    expect(summaryLine(clean, { lang: "en", color: false, unread: BIG_BUNDLE })).toMatch(
      /^▲ No problems found in the files that were checked \(\d+ checks, \d+ files\)\. 1 file was not checked/,
    );
    expect(summaryLine(clean, { lang: "pl", color: false, unread: [...BIG_BUNDLE, ...BIG_BUNDLE] })).toContain(
      "Nie sprawdzono 2 plików, bo są za duże",
    );
    const failed = renderText(crashed, { lang: "en", color: false });
    expect(failed.replace(/\s+/g, " ")).toContain("The check “Missing or too-open Supabase Row Level Security” stopped with an error");
    expect(summaryLine(crashed, { lang: "en", color: false })).toMatch(/^▲ The checks that finished found no problems .*1 check didn't finish/);
    expect(summaryLine(crashed, { lang: "pl", color: false })).toContain("1 sprawdzenie nie dobiegło końca");
    expect(summaryLine(clean, { lang: "en", color: false })).toMatch(/^✔ No problems found \(/);
  });

  it("uses correct Polish plural forms", () => {
    const result = (critical: number): ScanResult => ({
      ...vulnerable,
      findings: Array.from({ length: critical }, () => ({ ...vulnerable.findings[0]!, severity: "critical" as const })),
    });
    expect(summaryLine(result(1), { lang: "pl", color: false })).toContain("1 problem krytyczny ");
    expect(summaryLine(result(3), { lang: "pl", color: false })).toContain("3 problemy krytyczne ");
    expect(summaryLine(result(5), { lang: "pl", color: false })).toContain("5 problemów krytycznych ");
    expect(summaryLine(result(12), { lang: "pl", color: false })).toContain("12 problemów krytycznych ");
    expect(summaryLine(result(22), { lang: "pl", color: false })).toContain("22 problemy krytyczne ");
    expect(summaryLine(result(1), { lang: "en", color: false })).toContain("1 critical problem ");
  });

  it("has one summary sentence with plural forms for every surface", () => {
    expect(summarySentence({ critical: 0, warning: 1 }, 1, 7, "en")).toBe("Found 1 warning in 1 scanned file.");
    expect(summarySentence({ critical: 0, warning: 1 }, 1, 7, "pl")).toBe("Znaleziono 1 ostrzeżenie w 1 sprawdzonym pliku.");
    expect(summarySentence({ critical: 2, warning: 0 }, 3, 7, "pl")).toContain("w 3 sprawdzonych plikach");
    expect(summarySentence({ critical: 0, warning: 0 }, 1, 1, "en")).toContain("(1 check, 1 file)");
    expect(summarySentence({ critical: 0, warning: 0 }, 2, 5, "pl")).toContain("(5 sprawdzeń, 2 pliki)");
    expect(summarySentence({ critical: 0, warning: 3 }, 9, 7, "pl", { failed: 2 })).toContain("2 sprawdzenia nie dobiegły końca");
    expect(summarySentence({ critical: 0, warning: 3 }, 9, 7, "pl", { failed: 5 })).toContain("5 sprawdzeń nie dobiegło końca");
    expect(countsPhrase({ critical: 1, warning: 2 }, "en")).toBe("1 critical problem and 2 warnings");
  });
});

describe("groupFindings", () => {
  const resolved = (result: ScanResult, lang: "en" | "pl" = "en") =>
    result.findings.map((finding) => resolveFinding(ruleById(finding.ruleId)!, finding, lang));

  it("joins findings that need the same fix and merges their prompts", () => {
    const groups = groupFindings(resolved(repeated), "en");
    expect(groups).toHaveLength(1);
    const [group] = groups;
    expect(group!.more).toHaveLength(4);
    expect(group!.moreLabel).toBe("Same problem in 4 more places");
    expect(group!.prompts.generic).toContain(`The same problem is also in: ${MIGRATION}:3`);
    expect(group!.prompts.agent).toContain("supabase/migrations/20260201000000_more.sql:1");
    // Prompts for chat builders never name files: they only count the other places.
    expect(group!.prompts.builder).toContain("The same problem appears in 4 more places in the project.");
    expect(group!.prompts.builder).not.toContain("supabase/migrations");
    const pl = groupFindings(resolved(repeated, "pl"), "pl")[0]!;
    expect(pl.moreLabel).toBe("Ten sam problem w 4 innych miejscach");
    expect(pl.prompts.builder).toContain("jeszcze w 4 miejscach");
  });

  it("keeps different keys apart: each one needs its own replacement", () => {
    const keys = scan([VITE_PKG, { path: "src/a.ts", content: `const a = "${fake.stripe()}";\nconst b = "${fake.stripe()}";\n` }]);
    expect(keys.findings.length).toBe(2);
    expect(groupFindings(resolved(keys), "en")).toHaveLength(2);
  });

  it("keeps the sample project's findings apart: none of them is the same problem twice", () => {
    expect(groupFindings(resolved(vulnerable), "en")).toHaveLength(vulnerable.findings.length);
  });
});

describe("renderMarkdown", () => {
  it("escapes file names and excerpts from the scanned project", () => {
    const md = renderMarkdown(evil, { lang: "en" });
    expect(md).not.toContain(evilKey);
    expect(md).not.toMatch(ANSI);
    expect(md).not.toContain("\u202e");
    // Raw text is only allowed inside code blocks and code spans, where Markdown doesn't render HTML.
    const prose = md
      .replace(/^(`{3,})[^\n]*\n[\s\S]*?\n\1$/gm, "")
      .replace(/(`+)[\s\S]*?\1/g, "");
    expect(prose).not.toContain("<img");
    expect(prose).not.toContain("<script");
    expect(prose).not.toContain("](javascript:");
    expect(prose).toContain("&lt;img src=x onerror=alert(1)&gt;");
  });

  it("puts code in fences that the content can't close", () => {
    expect(mdCode("a`b")).toBe("``a`b``");
    expect(mdText("**bold** <b> [link](x) # title")).toBe("\\*\\*bold\\*\\* &lt;b&gt; \\[link\\](x) # title");
    expect(mdText("# heading")).toBe("\\# heading");
    const md = renderMarkdown(evil, { lang: "en" });
    // The excerpt contains ``` so its block needs a longer fence.
    expect(md).toContain("````text");
  });

  it("has the summary, findings, prompts and manual checks in both languages", () => {
    const en = renderMarkdown(vulnerable, { lang: "en", projectName: "tasknest" });
    // The first line marks the file as a shipbelt report, so a later scan skips it.
    expect(en).toMatch(/^<!-- generated by shipbelt -->\n# shipbelt security report: tasknest/);
    expect(en).toContain("## Critical problems");
    expect(en).toContain("```text");
    expect(en).toContain("<details>");
    expect(en).toContain("## Check these by hand");
    const pl = renderMarkdown(vulnerable, { lang: "pl" });
    expect(pl).toContain("## Problemy krytyczne");
    expect(pl).toContain("## Sprawdź to ręcznie");
  });

  it("lists the other places of a repeated problem and what wasn't checked", () => {
    const md = renderMarkdown(repeated, { lang: "en", unread: BIG_BUNDLE });
    expect(md.match(/^### /gm)).toHaveLength(1);
    expect(md).toContain("**Same problem in 4 more places:**");
    expect(md).toContain("**Not checked:**");
    expect(md).toContain("dist/assets/index-abc123.js (over 5 MB)");
    expect(md).toMatch(/^🟡 /m);
    expect(renderMarkdown(crashed, { lang: "pl" })).toContain("Sprawdzenie „Brak Row Level Security albo zbyt otwarte zasady w Supabase” zakończyło się błędem");
  });

  it("separates each manual check's title from its text and names the sources", () => {
    const md = renderMarkdown(clean, { lang: "en" });
    for (const check of MANUAL_CHECKS) expect(md).toContain(`- **${check.title.en}**\n\n  `);
    expect(md).toContain("[Tenzai: Bad Vibes]");
    expect(md).toContain("needs an explicit GRANT");
  });

  it("handles a clean project", () => {
    const md = renderMarkdown(clean, { lang: "en" });
    expect(md).toContain("No problems found");
    expect(md).not.toContain("## Critical problems");
  });
});

describe("renderHtml", () => {
  it("is one self-contained document", () => {
    const html = renderHtml(vulnerable, { lang: "en", projectName: "tasknest" });
    expect(html.startsWith("<!doctype html>")).toBe(true);
    expect(html).toContain('<html lang="en">');
    expect(html).toContain("prefers-color-scheme:dark");
    expect(html).toContain("@media print");
    expect(html).not.toMatch(/<(link|img|iframe)\b/);
    expect(html).not.toMatch(/src=["']?https?:/);
    expect(html.match(/<script\b/g)).toHaveLength(1);
    expect(renderHtml(vulnerable, { lang: "pl" })).toContain('<html lang="pl">');
  });

  it("escapes everything that comes from the scanned project", () => {
    const html = renderHtml(evil, { lang: "en", projectName: "<b>proj</b>" });
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<b>proj");
    expect(html).toContain("&#60;img src=x onerror=alert(1)&#62;.js");
    // The excerpt's </script> must not end our script or start a new one.
    expect(html.match(/<script\b/g)).toHaveLength(1);
    expect(html.match(/<\/script>/g)).toHaveLength(1);
    expect(html).toContain("&#60;/script&#62;");
    expect(html).not.toContain(evilKey);
    expect(html).not.toContain("\u202e");
  });

  it("has accessible prompt tabs and copy buttons for every prompt", () => {
    const html = renderHtml(vulnerable, { lang: "en" });
    const findings = vulnerable.findings.length;
    expect(html.match(/role="tablist"/g)?.length).toBe(findings);
    expect(html.match(/role="tab"/g)?.length).toBe(findings * 3);
    expect(html.match(/role="tabpanel"/g)?.length).toBe(findings * 3);
    expect(html.match(/data-copy="/g)?.length).toBe(findings * 3);
    expect(html).toContain('aria-live="polite"');
    expect(html).toContain("Lovable, Bolt, v0, Replit");
  });

  it("adds no landmark per finding, so screen readers' landmark lists stay short", () => {
    const html = renderHtml(vulnerable, { lang: "en" });
    // Named regions only for the page's parts (critical, warnings, manual checks), none inside a finding.
    expect(html.match(/<section\b[^>]*aria-labelledby/g)).toHaveLength(3);
    expect(html).not.toMatch(/<aside\b/);
    expect(html).not.toContain('class="prompts" aria-labelledby');
  });

  it("wraps long paths instead of making the page wider than a phone", () => {
    expect(renderHtml(repeated, { lang: "en" })).toContain("p,li{overflow-wrap:anywhere}");
  });

  it("has an index of the problems and shows a repeated problem once, with the other places", () => {
    const html = renderHtml(repeated, { lang: "en", unread: BIG_BUNDLE });
    expect(html.match(/<article\b/g)).toHaveLength(1);
    expect(html).toContain("Same problem in 4 more places");
    expect(html).toContain("supabase/migrations/20260201000000_more.sql:1");
    expect(html).toContain("dist/assets/index-abc123.js (over 5 MB)");
    const many = renderHtml(vulnerable, { lang: "en" });
    expect(many).toMatch(/<nav\b[^>]*>[\s\S]*href="#f1"/);
    expect(many).toContain('id="f1"');
  });

  it("keeps its marker and says who made it in correct Polish", () => {
    const html = renderHtml(clean, { lang: "pl" });
    expect(html).toContain(`<meta name="generator" content="shipbelt ${VERSION}">`);
    expect(html).toContain(`Raport wygenerowany przez shipbelt ${VERSION}`);
    expect(html).toContain("Tenzai");
  });

  it("allows only its own script through the Content-Security-Policy", () => {
    const hash = `sha256-${createHash("sha256").update(SCRIPT).digest("base64")}`;
    expect(SCRIPT_HASH, `update SCRIPT_HASH in report/html.ts to ${hash}`).toBe(hash);
    const html = renderHtml(clean, { lang: "en" });
    expect(html).toContain(`script-src '${hash}'`);
    expect(html).toContain(`<script>${SCRIPT}</script>`);
    expect(SCRIPT).not.toMatch(/<\/script/i);
  });

  it("handles a clean project", () => {
    const html = renderHtml(clean, { lang: "pl" });
    expect(html).toContain("Nie znaleziono problemów");
    expect(html).not.toContain('class="finding');
    expect(html).toContain("Sprawdź to ręcznie");
  });
});

describe("renderJson", () => {
  it("has a stable shape", () => {
    const report = JSON.parse(renderJson(vulnerable, { lang: "en" })) as ReturnType<typeof jsonReport>;
    expect(Object.keys(report)).toEqual([
      "schema",
      "tool",
      "lang",
      "summary",
      "findings",
      "manualChecks",
      "rules",
      "hadGitInfo",
      "notChecked",
      "errors",
    ]);
    expect(report.schema).toBe(JSON_SCHEMA);
    expect(report.schema).toBe("https://github.com/grhr0/shipbelt/schema/report-v1");
    expect(report.tool).toEqual({ name: "shipbelt", version: VERSION });
    expect(report.summary.critical + report.summary.warning).toBe(vulnerable.findings.length);
    expect(report.summary.filesScanned).toBe(vulnerable.stats.filesScanned);
    expect(report.hadGitInfo).toBe(false);
    const finding = report.findings[0]!;
    for (const key of ["ruleId", "severity", "file", "line", "column", "excerpt", "vars", "title", "what", "impact", "fix", "prompts", "references"]) {
      expect(finding, key).toHaveProperty(key);
    }
    expect(Object.keys(finding.prompts)).toEqual(["generic", "builder", "agent"]);
    expect(report.findings.every((f) => !/\{[a-zA-Z]+\}/.test(f.title + f.what + f.prompts.generic))).toBe(true);
    expect(report.manualChecks[0]).toEqual({
      id: "authorization",
      title: expect.any(String),
      body: expect.any(String),
      sources: [{ label: "Tenzai: Bad Vibes", url: expect.stringContaining("https://tenzai.com/") }],
    });
  });

  it("lists files that weren't checked and checks that didn't finish", () => {
    expect(jsonReport(clean, { lang: "en", unread: BIG_BUNDLE }).notChecked).toEqual(BIG_BUNDLE);
    expect(jsonReport(clean, { lang: "en" }).notChecked).toEqual([]);
    expect(jsonReport(crashed, { lang: "en" }).errors).toEqual([{ ruleId: "supabase-rls", reason: "crash", message: "boom" }]);
    expect(jsonReport(clean, { lang: "en" }).errors).toEqual([]);
  });

  it("resolves texts in the chosen language", () => {
    const en = jsonReport(vulnerable, { lang: "en" });
    const pl = jsonReport(vulnerable, { lang: "pl" });
    expect(pl.lang).toBe("pl");
    expect(pl.findings[0]!.title).not.toBe(en.findings[0]!.title);
    expect(pl.manualChecks[0]!.title).not.toBe(en.manualChecks[0]!.title);
  });

  it("never contains a full secret", () => {
    const text = renderJson(scan(sampleProject()), { lang: "en" });
    for (const file of sampleProject()) {
      for (const m of file.content.matchAll(/(sk_live_|sk-proj-|sb_secret_)[A-Za-z0-9_-]{20,}/g)) expect(text).not.toContain(m[0]);
    }
    expect(text).not.toContain(evilKey);
  });

  it("handles a clean project", () => {
    const report = jsonReport(clean, { lang: "en" });
    expect(report.findings).toEqual([]);
    expect(report.summary).toEqual({ critical: 0, warning: 0, filesScanned: clean.stats.filesScanned });
  });
});

describe("renderSarif", () => {
  type Log = ReturnType<typeof sarifReport>;
  const log = JSON.parse(renderSarif(vulnerable)) as Log;
  const run = log.runs[0]!;

  it("is SARIF 2.1.0 with the tool described", () => {
    expect(log.version).toBe("2.1.0");
    expect(log.$schema).toMatch(/sarif-2\.1\.0/);
    expect(run.tool.driver).toMatchObject({ name: "shipbelt", version: VERSION, informationUri: "https://github.com/grhr0/shipbelt" });
  });

  it("describes every rule that has results, without finding-specific placeholders", () => {
    const ids = new Set(vulnerable.findings.map((f) => f.ruleId));
    expect(run.tool.driver.rules.map((r) => r.id).sort()).toEqual([...ids].sort());
    for (const rule of run.tool.driver.rules) {
      expect(rule.name).toMatch(/^[A-Z][A-Za-z0-9]+$/);
      expect(rule.shortDescription.text.length).toBeGreaterThan(0);
      expect(rule.shortDescription.text.length).toBeLessThanOrEqual(1024);
      expect(rule.fullDescription.text.length).toBeLessThanOrEqual(1024);
      expect(rule.help.text.length).toBeGreaterThan(0);
      expect(rule.help.markdown.length).toBeGreaterThan(0);
      expect(rule.properties.tags).toEqual(["security"]);
      expect(rule.defaultConfiguration.level).toMatch(/^(error|warning)$/);
      expect(rule.shortDescription.text + rule.fullDescription.text + rule.help.text).not.toMatch(/\{[a-zA-Z]+\}/);
      const source = RULES.find((r) => r.id === rule.id)!;
      if (source.references[0]) expect(rule.helpUri).toBe(source.references[0].url);
    }
  });

  /** What the old rule help said for every alert, taken from the default variant: false for these findings. */
  const DEFAULT_VARIANT_CLAIMS: Record<string, Record<"en" | "pl", string[]>> = {
    "hardcoded-secret": {
      en: ["Secret in browser code", "every visitor downloads", "Anyone can copy the key"],
      pl: ["Sekret w kodzie przeglądarki", "pobiera każdy odwiedzający", "Każdy może skopiować klucz"],
    },
    "supabase-rls": {
      en: ["has no Row Level Security", "Turn on RLS for", "none of your SQL files turns on"],
      pl: ["nie ma włączonego Row Level Security", "Włącz RLS dla tabeli", "żaden z Twoich plików SQL nie włącza"],
    },
    "firebase-open-rules": { en: ["let anyone change"], pl: ["pozwalają każdemu zmieniać"] },
  };

  it("describes each rule in words that hold for every alert of it, whatever the variant", () => {
    const f = createFake(81);
    const project = scan(
      [
        VITE_PKG,
        { path: "supabase/functions/checkout/index.ts", content: `const stripe = "${f.stripe()}";\n` },
        {
          path: "supabase/migrations/001_todos.sql",
          content: 'create table public.todos (id int, user_id uuid);\nalter table public.todos enable row level security;\ncreate policy "anyone can update" on public.todos for update using (true);\n',
        },
        { path: "firestore.rules", content: "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /posts/{id} { allow read: if true; allow write: if request.auth != null; }\n  }\n}\n" },
      ],
      { now: Date.UTC(2026, 11, 1) },
    );
    expect(project.findings.map((x) => `${x.severity} ${x.ruleId} ${x.variant}`).sort()).toEqual([
      "warning firebase-open-rules open-read",
      "warning hardcoded-secret server",
      "warning supabase-rls permissive",
    ]);
    for (const lang of ["en", "pl"] as const) {
      const run = sarifReport(project, { lang }).runs[0]!;
      for (const descriptor of run.tool.driver.rules) {
        const rule = RULES.find((r) => r.id === descriptor.id)!;
        const summary = ruleSummary(rule, lang);
        expect(descriptor.shortDescription.text).toBe(summary.title);
        expect(descriptor.fullDescription.text).toBe(summary.description);
        expect(descriptor.help.text.startsWith(summary.description)).toBe(true);
        // Nothing from the default (most severe) variant's texts, which would contradict these alerts.
        const all = descriptor.shortDescription.text + descriptor.fullDescription.text + descriptor.help.text + descriptor.help.markdown;
        for (const banned of DEFAULT_VARIANT_CLAIMS[descriptor.id]![lang]) expect(all, `${descriptor.id}/${lang}`).not.toContain(banned);
      }
    }
    const en = sarifReport(project).runs[0]!.tool.driver.rules.map((r) => [r.id, r.shortDescription.text]);
    expect(en).toEqual(
      expect.arrayContaining([
        ["hardcoded-secret", "Secret written into code"],
        ["supabase-rls", "Missing or too-open Supabase Row Level Security"],
        ["firebase-open-rules", "Firebase security rules open to everyone"],
      ]),
    );
  });

  it("has one result per finding with level, location and a fingerprint", () => {
    expect(run.results).toHaveLength(vulnerable.findings.length);
    run.results.forEach((result, i) => {
      const finding = vulnerable.findings[i]!;
      expect(result.ruleId).toBe(finding.ruleId);
      expect(run.tool.driver.rules[result.ruleIndex!]!.id).toBe(finding.ruleId);
      expect(result.level).toBe(finding.severity === "critical" ? "error" : "warning");
      expect(result.message.text.length).toBeGreaterThan(0);
      const location = result.locations[0]!.physicalLocation;
      expect(location.artifactLocation.uri).toBe(finding.file.split("/").map(encodeURIComponent).join("/"));
      expect(location.region).toEqual({ startLine: finding.line, startColumn: finding.column });
      expect(result.partialFingerprints.primaryLocationLineHash).toMatch(/^[0-9a-f]{16}:\d+$/);
    });
    const hashes = run.results.map((r) => r.partialFingerprints.primaryLocationLineHash);
    expect(new Set(hashes).size).toBe(hashes.length);
  });

  it("is deterministic", () => {
    expect(renderSarif(scan(sampleProject()))).toBe(renderSarif(scan(sampleProject())));
  });

  it("keeps fingerprints when a finding moves to another line", () => {
    const at = (prefix: string) =>
      sarifReport(scan([VITE_PKG, { path: "src/a.ts", content: `${prefix}const k = "${evilKey}";\n` }])).runs[0]!.results[0]!.partialFingerprints
        .primaryLocationLineHash;
    expect(at("")).toBe(at("\n\n// moved down\n"));
  });

  it("makes paths relative to the repository root and encodes them", () => {
    const sub = sarifReport(evil, { uriPrefix: "apps/web/" }).runs[0]!;
    expect(sub.results[0]!.locations[0]!.physicalLocation.artifactLocation.uri).toBe(
      "apps/web/src/%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E.js",
    );
    expect(sarifReport(vulnerable, { uriPrefix: "./apps/web" }).runs[0]!.results[0]!.locations[0]!.physicalLocation.artifactLocation.uri).toMatch(
      /^apps\/web\/[^/]/,
    );
  });

  it("can be written in Polish", () => {
    const pl = sarifReport(vulnerable, { lang: "pl" }).runs[0]!;
    expect(pl.results[0]!.message.text).toContain("Jak to naprawić");
  });

  it("tells the viewer what the scan couldn't cover", () => {
    const run = sarifReport(crashed, { unread: BIG_BUNDLE, uriPrefix: "apps/web" }).runs[0]!;
    expect(run.invocations[0]!.executionSuccessful).toBe(false);
    const [error, unread] = run.invocations[0]!.toolExecutionNotifications;
    expect(error).toEqual(expect.objectContaining({ level: "error", associatedRule: { id: "supabase-rls" } }));
    expect(unread).toEqual(
      expect.objectContaining({
        level: "warning",
        locations: [{ physicalLocation: { artifactLocation: { uri: "apps/web/dist/assets/index-abc123.js" } } }],
      }),
    );
    expect(sarifReport(clean).runs[0]!.invocations[0]).toEqual({ executionSuccessful: true, toolExecutionNotifications: [] });
  });

  it("handles a clean project", () => {
    const empty = sarifReport(clean).runs[0]!;
    expect(empty.results).toEqual([]);
    expect(empty.tool.driver.rules).toEqual([]);
  });
});

describe("ruleSummary", () => {
  it("describes every check in both languages, without finding-specific placeholders", () => {
    for (const rule of RULES) {
      for (const lang of ["en", "pl"] as const) {
        const { title, description } = ruleSummary(rule, lang);
        expect(title.length, `${rule.id}/${lang}`).toBeGreaterThan(5);
        expect(description.length, `${rule.id}/${lang}`).toBeGreaterThan(80);
        expect(title + description).not.toMatch(/\{[a-zA-Z]+\}|TODO/);
        expect(genericRuleTitle(rule, lang)).toBe(title);
      }
      expect(rule.summary.title.pl).not.toBe(rule.summary.title.en);
      expect(rule.summary.description.pl).not.toBe(rule.summary.description.en);
    }
  });

  it("names each check by what it covers, not by its most severe case (the list of checks, SARIF, \"didn't finish\")", () => {
    const titles = Object.fromEntries(RULES.map((rule) => [rule.id, genericRuleTitle(rule, "en")]));
    expect(titles).toEqual({
      "supabase-secret-key": "Supabase secret key in code or a public variable",
      "hardcoded-secret": "Secret written into code",
      "public-env-secret": "Secret in a public environment variable",
      "llm-key-in-browser": "AI API called from the browser",
      "supabase-rls": "Missing or too-open Supabase Row Level Security",
      "firebase-open-rules": "Firebase security rules open to everyone",
      "env-file-exposed": ".env file with secrets that is or could be committed to git",
    });
    // The descriptions mention the cases the old titles left out.
    const en = (id: string) => ruleSummary(ruleById(id)!, "en").description;
    expect(en("hardcoded-secret")).toMatch(/server code and tests it's a warning/);
    expect(en("supabase-rls")).toMatch(/policies that let anyone/);
    expect(en("firebase-open-rules")).toMatch(/only read or add data/);
    expect(en("env-file-exposed")).toMatch(/not covered by \.gitignore.*\.env\.example/);
    expect(ruleSummary(ruleById("supabase-rls")!, "pl").description).toMatch(/zbyt|pozwalają każdemu/);
  });
});

describe("genericText", () => {
  it("turns finding-specific templates into generic rule texts", () => {
    expect(genericText("{file} contains a Supabase key with full access ({format}). It is bad.", "en")).toBe(
      "This file contains a Supabase key with full access. It is bad.",
    );
    expect(genericText("Remove the key from {file}.", "en")).toBe("Remove the key from this file.");
    expect(genericText("Anyone can use it as you: {abuse}. No skills needed.", "en")).toBe("Anyone can use it as you. No skills needed.");
    expect(genericText("W pliku {file} jest klucz.", "pl")).toBe("W tym pliku jest klucz.");
    expect(genericText("Usuń klucz z pliku {file}.", "pl")).toBe("Usuń klucz z tego pliku.");
    expect(genericText("Zmienna {variable} w pliku {file} zawiera klucz.", "pl")).toBe("Zmienna w tym pliku zawiera klucz.");
    expect(genericText("Table {unknownThing} has no policy", "en", "title")).toBe("Table has no policy");
    expect(genericText("Secret in browser code: {provider}", "en", "title")).toBe("Secret in browser code");
    // Sentences with placeholders it can't phrase generically are left out, not garbled.
    expect(genericText("Table {table} is open. Anyone can read it.", "en")).toBe("Anyone can read it.");
    expect(genericText("Run `git rm --cached {file}`. Then commit.", "en")).toBe("Then commit.");
    expect(genericText("Rename it to {safeName}. Then redeploy.", "en", "step")).toBe("");
  });
});
