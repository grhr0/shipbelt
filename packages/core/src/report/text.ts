import { MANUAL_CHECKS, UI } from "../i18n.js";
import type { Lang, ScanResult } from "../types.js";
import { VERSION } from "../version.js";
import { groupFindings } from "./group.js";
import { notCheckedLines, resolveAll } from "./rule-texts.js";
import { gapsOf, hasGaps, R, scanErrors, scannedPhrase, severityLabel, summarySentence, tr, type Gaps } from "./strings.js";
import { countBySeverity, sanitize, wrap, type UnreadFile } from "./util.js";

export interface TextOptions {
  lang: Lang;
  /** Use ANSI colours. */
  color: boolean;
  /** Line width to wrap at (clamped to 40–100, default 80). */
  width?: number;
  /** Shown in the header, e.g. the scanned folder's name. */
  projectName?: string;
  /** The command that produced this report, for the "run it again" hints (default `npx shipbelt`). */
  command?: string;
  /** Files the caller couldn't read: named in the report and in the summary. */
  unread?: UnreadFile[];
  /** The caller stopped reading the project early (a file-count or size limit): said in the report and in the summary. */
  truncated?: boolean;
}

type Style = (text: string) => string;

function styles(color: boolean) {
  const sgr = (open: string): Style => (color ? (text) => `\u001b[${open}m${text}\u001b[0m` : (text) => text);
  return {
    bold: sgr("1"),
    dim: sgr("2"),
    critical: sgr("1;31"),
    warning: sgr("1;33"),
    ok: sgr("1;32"),
    file: sgr("36"),
    prompt: sgr("35"),
    heading: sgr("1"),
  };
}

const MARK = { critical: "✖", warning: "▲", ok: "✔" } as const;

/** Mark and colour of a result. Unread files, unfinished checks or a scan cut off early turn a clean result into a warning: it isn't complete. */
function tone(counts: { critical: number; warning: number }, gaps: Required<Gaps>): keyof typeof MARK {
  if (counts.critical) return "critical";
  return counts.warning || hasGaps(gaps) ? "warning" : "ok";
}

/** One line that sums up a scan, with a mark and colour (the last line of a text report). */
export function summaryLine(result: ScanResult, options: { lang: Lang; color: boolean; unread?: UnreadFile[]; truncated?: boolean }): string {
  const { lang } = options;
  const s = styles(options.color);
  const counts = countBySeverity(result);
  const gaps = gapsOf(result, options.unread, options.truncated);
  const level = tone(counts, gaps);
  return s[level](`${MARK[level]} ${summarySentence(counts, result.stats.filesScanned, result.rules.length, lang, gaps)}`);
}

/** A report for terminals. Plain text, or with ANSI colours when `color` is true. */
export function renderText(result: ScanResult, options: TextOptions): string {
  const { lang } = options;
  const width = Math.max(40, Math.min(100, options.width ?? 80));
  const s = styles(options.color);
  const out: string[] = [];
  const unread = options.unread ?? [];
  const para = (text: string, indent: string, style: Style = (x) => x) => {
    for (const line of wrap(sanitize(text), width, indent)) out.push(style(line));
  };
  const rule = (title: string, style: Style) => {
    const head = `── ${title} `;
    out.push(style(head + "─".repeat(Math.max(3, Math.min(width, 72) - head.length))));
  };
  // A command people copy is never wrapped: a line break would split it into two commands.
  const command = (text: string) => out.push(`    ${sanitize(text)}`);

  const title = options.projectName
    ? `shipbelt ${VERSION} · ${tr(R.reportFor, lang, { project: sanitize(options.projectName) })}`
    : `shipbelt ${VERSION} · ${UI.reportTitle[lang]}`;
  out.push(s.bold(title));
  const kinds = (Object.keys(result.stats.kinds) as (keyof typeof result.stats.kinds)[])
    .filter((kind) => result.stats.kinds[kind] > 0)
    .map((kind) => `${UI.kind[kind][lang]}: ${result.stats.kinds[kind]}`);
  para(`${scannedPhrase(result.stats.filesScanned, lang)}${kinds.length ? ` (${kinds.join(", ")})` : ""}`, "", s.dim);
  if (!result.hadGitInfo && result.stats.kinds.env > 0) para(UI.noGitInfo[lang], "", s.dim);
  const notChecked = notCheckedLines(unread, scanErrors(result), lang, options.truncated);
  if (notChecked.length) {
    para(`${tr(R.notChecked, lang)}:`, "", s.warning);
    for (const line of notChecked) para(line, "    ", s.warning);
  }
  out.push("");

  const groups = groupFindings(resolveAll(result, lang), lang);
  const body = "    ";
  for (const severity of ["critical", "warning"] as const) {
    const items = groups.filter((g) => g.first.finding.severity === severity);
    if (!items.length) continue;
    const style = severity === "critical" ? s.critical : s.warning;
    const count = items.reduce((n, g) => n + 1 + g.more.length, 0);
    rule(`${tr(severity === "critical" ? R.criticalHeading : R.warningHeading, lang)} (${count})`, style);
    if (severity === "warning") para(tr(R.warningIntro, lang), "", s.dim);
    out.push("");
    for (const group of items) {
      const item = group.first;
      const f = item.finding;
      const label = `${MARK[severity]} ${severityLabel(f.severity, lang).toUpperCase()}  `;
      wrap(sanitize(item.title), width, body, label).forEach((line, i) => {
        out.push(i === 0 ? style(label.trimEnd()) + "  " + s.bold(line.slice(label.length)) : s.bold(line));
      });
      out.push(`${body}${s.file(sanitize(`${f.file}:${f.line}`))}`);
      if (f.excerpt) {
        for (const line of wrap(sanitize(f.excerpt), width, `${body}│ `)) out.push(s.dim(line));
      }
      out.push("");
      const section = (label: string, text: string) => {
        if (!text) return;
        out.push(body + s.heading(label));
        para(text, body);
        out.push("");
      };
      section(UI.whatItMeans[lang], item.what);
      section(UI.whatCouldHappen[lang], item.impact);
      if (item.fix.length) {
        out.push(body + s.heading(UI.howToFix[lang]));
        item.fix.forEach((step, i) => {
          const num = `${i + 1}. `;
          for (const line of wrap(sanitize(step), width, body + " ".repeat(num.length), body + num)) out.push(line);
        });
        out.push("");
      }
      if (item.rotate) section(UI.rotateTitle[lang], item.rotate);
      if (group.more.length) {
        out.push(body + s.heading(group.moreLabel));
        for (const other of group.more) {
          const o = other.finding;
          // The title is repeated only when it names something else (another table, another variable).
          const what = other.title !== item.title ? `  ${sanitize(other.title)}` : "";
          out.push(`${body}• ${s.file(sanitize(`${o.file}:${o.line}`))}${what}`);
          if (o.excerpt) for (const line of wrap(sanitize(o.excerpt), width, `${body}  │ `)) out.push(s.dim(line));
        }
        out.push("");
      }
      if (group.prompts.generic) {
        out.push(body + s.heading(tr(R.promptAny, lang)));
        for (const paragraph of group.prompts.generic.split("\n\n")) para(paragraph, body, s.prompt);
        out.push("");
      }
    }
  }
  const rerun = options.command ?? "npx shipbelt";
  if (groups.length) {
    para(tr(R.rerunHint, lang), "", s.dim);
    command(rerun);
    para(tr(R.promptsHint, lang), "", s.dim);
    command(`${rerun} --format html --out ${lang === "pl" ? "raport-shipbelt.html" : "shipbelt-report.html"}`);
    out.push("");
  }

  rule(UI.manualTitle[lang], s.heading);
  para(UI.manualIntro[lang], "");
  for (const check of MANUAL_CHECKS) {
    for (const line of wrap(check.title[lang], width, "    ", "  • ")) out.push(line);
  }
  para(tr(R.manualHint, lang), "  ", s.dim);
  out.push("");
  para(UI.privacy[lang], "", s.dim);
  out.push("");
  if (result.stats.filesScanned === 0) {
    para(tr(R.noFiles, lang), "", s.warning);
    out.push("");
  }
  const counts = countBySeverity(result);
  const gaps = gapsOf(result, unread, options.truncated);
  const level = tone(counts, gaps);
  const sentence = summarySentence(counts, result.stats.filesScanned, result.rules.length, lang, gaps);
  for (const line of wrap(sentence, width, "  ", `${MARK[level]} `)) out.push(s[level](line));
  if (counts.critical) para(tr(R.fixFirst, lang), "  ");
  return out.join("\n") + "\n";
}
