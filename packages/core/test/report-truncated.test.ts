import { describe, expect, it } from "vitest";
import { ignoreMatcher } from "../src/ignore-files.js";
import { jsonReport, renderHtml, renderMarkdown, renderText, sarifReport, summaryLine, summarySentence } from "../src/report/index.js";
import { cleanSampleProject, sampleProject } from "../src/sample/index.js";
import { scan } from "../src/scan.js";

// A scan its caller cut off (the CLI stops after 20,000 files, the web app also after
// 200 MB) must never read as a clean, complete one, in any format.

const clean = scan(cleanSampleProject());
const vulnerable = scan(sampleProject());

describe("a scan cut off early (truncated)", () => {
  it("is never a plain 'No problems found' in the summary sentence", () => {
    const en = summarySentence({ critical: 0, warning: 0 }, 20000, 7, "en", { truncated: true });
    expect(en).toBe(
      "No problems found in the files that were checked (7 checks, 20000 files). The project is too big, so shipbelt stopped reading early and didn't check the rest.",
    );
    expect(summarySentence({ critical: 0, warning: 0 }, 20000, 7, "pl", { truncated: true })).toBe(
      "Nie znaleziono problemów w sprawdzonych plikach (7 sprawdzeń, 20000 plików). Projekt jest za duży, więc shipbelt przerwał czytanie i reszty nie sprawdził.",
    );
    expect(summarySentence({ critical: 1, warning: 0 }, 3, 7, "en", { truncated: true })).toBe(
      "Found 1 critical problem in 3 scanned files. The project is too big, so shipbelt stopped reading early and didn't check the rest.",
    );
    expect(summarySentence({ critical: 0, warning: 0 }, 3, 7, "en", { truncated: true, unread: 2 })).toContain(
      "didn't check the rest. 2 files were not checked",
    );
  });

  it("turns the text summary and report yellow and lists the rest as not checked", () => {
    expect(summaryLine(clean, { lang: "en", color: false })).toMatch(/^✔ No problems found \(/);
    expect(summaryLine(clean, { lang: "en", color: false, truncated: true })).toMatch(/^▲ No problems found in the files that were checked .* stopped reading early/);
    const text = renderText(clean, { lang: "en", color: false, truncated: true }).replace(/\s+/g, " ");
    expect(text).toContain("Not checked: The rest of the project (shipbelt stopped reading early because the project is too big).");
    expect(text).not.toContain("✔");
    expect(renderText(clean, { lang: "pl", color: false, truncated: true }).replace(/\s+/g, " ")).toContain("Niesprawdzone: Reszta projektu (shipbelt przerwał czytanie, bo projekt jest za duży).");
  });

  it("is yellow in Markdown (the Action's job summary) and HTML", () => {
    const markdown = renderMarkdown(clean, { lang: "en", truncated: true });
    expect(markdown).toContain("🟡 **No problems found in the files that were checked");
    expect(markdown).toContain("**Not checked:**");
    expect(markdown).not.toContain("🟢");
    expect(renderMarkdown(clean, { lang: "en" })).toContain("🟢");
    const html = renderHtml(clean, { lang: "en", truncated: true });
    expect(html).toContain('<div class="summary warning">');
    expect(html).toContain("The rest of the project");
    // Findings stay as they are: critical stays red.
    expect(renderMarkdown(vulnerable, { lang: "en", truncated: true })).toMatch(/🔴 \*\*Found .*stopped reading early/);
  });

  it("is flagged in JSON and SARIF", () => {
    expect(jsonReport(clean, { lang: "en", truncated: true }).truncated).toBe(true);
    // No flag at all for a complete scan: the shape of existing reports doesn't change.
    expect("truncated" in jsonReport(clean, { lang: "en" })).toBe(false);
    const keys = Object.keys(jsonReport(clean, { lang: "en", truncated: true }));
    expect(keys.slice(keys.indexOf("notChecked"))).toEqual(["notChecked", "truncated", "errors"]);
    const run = sarifReport(clean, { truncated: true }).runs[0]!;
    expect(run.invocations[0]!.toolExecutionNotifications).toEqual([
      { level: "warning", message: { text: expect.stringMatching(/^Not checked: The rest of the project/) } },
    ]);
    expect(sarifReport(clean).runs[0]!.invocations[0]!.toolExecutionNotifications).toEqual([]);
  });
});

describe("ignoreMatcher", () => {
  const files = [
    { path: ".shipbeltignore", content: "vendor/\n*.min.js\n" },
    { path: "packages/app/.shipbeltignore", content: "generated/\n!keep.min.js\n" },
  ];
  const ignored = ignoreMatcher(files, ".shipbeltignore");

  it("applies ignore files the way scan does: every folder's file, deeper files win, folders end with /", () => {
    expect(ignored("vendor/huge.js")).toBe(true);
    expect(ignored("vendor/")).toBe(true);
    expect(ignored("a/b/c.min.js")).toBe(true);
    expect(ignored("packages/app/generated/x.ts")).toBe(true);
    expect(ignored("packages/app/keep.min.js")).toBe(false);
    expect(ignored("generated/x.ts")).toBe(false);
    expect(ignored("src/main.ts")).toBe(false);
    expect(ignoreMatcher([], ".shipbeltignore")("vendor/x.js")).toBe(false);
  });

  it("agrees with what scan leaves out", () => {
    const project = [...files, { path: "vendor/a.ts", content: "x\n" }, { path: "src/a.ts", content: "x\n" }, { path: "packages/app/keep.min.js", content: "x\n" }];
    const scanned = scan(project).stats.filesScanned;
    const kept = project.filter((file) => !ignored(file.path)).length;
    expect(scanned).toBe(kept);
  });
});
