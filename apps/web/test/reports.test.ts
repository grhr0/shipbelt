import { describe, expect, it } from "vitest";
import { cleanSampleProject, scan, summarySentence, countBySeverity } from "@shipbelt/core";
import { gapsOf, reportGaps, withoutShipbeltIgnored } from "../src/lib/notes";
import type { ScanNotes } from "../src/lib/protocol";
import { reportText } from "../src/lib/reports";

const clean = scan(cleanSampleProject());

function notes(partial: Partial<ScanNotes> = {}): ScanNotes {
  return { truncated: false, tooLarge: 0, skipped: [], binary: 0, capped: false, zipSkipped: 0, unreadable: 0, ...partial };
}

const SKIPPED = notes({
  tooLarge: 1,
  zipSkipped: 1,
  unreadable: 1,
  skipped: [
    { path: "src/big-config.ts", why: "too-large" },
    { path: "src/bomb.ts", why: "zip" },
    { path: "src/moved.ts", why: "unreadable" },
  ],
});

describe("downloaded reports", () => {
  it("name the files the page says weren't checked, like the CLI's reports", () => {
    const page = summarySentence(countBySeverity(clean), clean.stats.filesScanned, clean.rules.length, "en", gapsOf(clean, SKIPPED));
    expect(page).toContain("3 files were not checked");

    const markdown = reportText("md", clean, SKIPPED, "en", "clean-app");
    expect(markdown).toContain("🟡 **No problems found in the files that were checked");
    expect(markdown).toContain("3 files were not checked");
    expect(markdown).not.toContain("🟢");
    for (const line of ["src/big-config.ts (over 5 MB)", "src/bomb.ts (couldn't be read)", "src/moved.ts (couldn't be read)"]) expect(markdown).toContain(line);

    const html = reportText("html", clean, SKIPPED, "pl", "clean-app");
    expect(html).toContain('<div class="summary warning">');
    expect(html).toContain("Nie sprawdzono 3 plików");
    expect(html).toContain("src/big-config.ts (ponad 5 MB)");

    const json = JSON.parse(reportText("json", clean, SKIPPED, "en", "clean-app")) as { notChecked: unknown; truncated?: boolean };
    expect(json.notChecked).toEqual([
      { path: "src/big-config.ts", reason: "too-large" },
      { path: "src/bomb.ts", reason: "unreadable" },
      { path: "src/moved.ts", reason: "unreadable" },
    ]);
    expect(json.truncated).toBeUndefined();
  });

  it("say when reading stopped early: too many files or megabytes", () => {
    for (const stopped of [notes({ truncated: true }), notes({ capped: true })]) {
      expect(reportGaps(stopped).truncated).toBe(true);
      const markdown = reportText("md", clean, stopped, "en", "big-app");
      expect(markdown).toContain("🟡 **No problems found in the files that were checked");
      expect(markdown).toContain("The project is too big, so shipbelt stopped reading early");
      expect(reportText("html", clean, stopped, "en", "big-app")).toContain('<div class="summary warning">');
      expect((JSON.parse(reportText("json", clean, stopped, "en", "big-app")) as { truncated?: boolean }).truncated).toBe(true);
      // The page's summary says the same.
      expect(summarySentence(countBySeverity(clean), clean.stats.filesScanned, clean.rules.length, "en", gapsOf(clean, stopped))).toContain("stopped reading early");
    }
  });

  it("stay clean when everything was read", () => {
    expect(reportText("md", clean, notes(), "en", "clean-app")).toContain("🟢 **No problems found (");
    expect(JSON.parse(reportText("json", clean, notes(), "en", "clean-app"))).toMatchObject({ notChecked: [] });
  });
});

describe(".shipbeltignore and files that weren't read", () => {
  it("files the user excluded aren't 'not checked', and the counts follow", () => {
    const before = notes({
      tooLarge: 2,
      zipSkipped: 1,
      skipped: [
        { path: "vendor/huge.js", why: "too-large" },
        { path: "dist/app.js", why: "too-large" },
        { path: "vendor/lib/x.ts", why: "zip" },
      ],
    });
    const after = withoutShipbeltIgnored(before, [
      { path: ".shipbeltignore", content: "vendor/\n" },
      { path: "src/a.ts", content: "export const a = 1;\n" },
    ]);
    expect(after.skipped).toEqual([{ path: "dist/app.js", why: "too-large" }]);
    expect(after).toMatchObject({ tooLarge: 1, zipSkipped: 0, unreadable: 0 });
    expect(gapsOf(clean, after).unread).toBe(1);
    // Without a .shipbeltignore nothing changes.
    expect(withoutShipbeltIgnored(before, [{ path: "src/a.ts", content: "" }])).toEqual(before);
  });
});
