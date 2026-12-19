import { renderHtml, renderJson, renderMarkdown, type Lang, type ScanResult } from "@shipbelt/core";
import { reportGaps } from "./notes";
import type { ScanNotes } from "./protocol";

/** The formats of the "Download the report" buttons (the key is the file extension). */
export type ReportFormat = "md" | "html" | "json";

/**
 * The text of a downloaded report. It says what the page says: the files that weren't
 * checked, by name, and whether reading stopped early, so a clean download is never
 * mistaken for a complete one. `projectName` is the name shown on the page.
 */
export function reportText(format: ReportFormat, result: ScanResult, notes: ScanNotes, lang: Lang, projectName: string): string {
  const gaps = reportGaps(notes);
  switch (format) {
    case "md":
      return renderMarkdown(result, { lang, projectName, ...gaps });
    case "html":
      return renderHtml(result, { lang, projectName, ...gaps });
    case "json":
      return renderJson(result, { lang, ...gaps });
  }
}
