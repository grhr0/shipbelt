import { MANUAL_CHECKS } from "../i18n.js";
import { VERSION } from "../version.js";
import type { Lang, Reference, ScanError, ScanResult, Severity } from "../types.js";
import { scanErrors } from "./strings.js";
import { resolveAll } from "./rule-texts.js";
import { countBySeverity, type UnreadFile } from "./util.js";

/**
 * Identifies the report format and its version. It is a name, not a downloadable file:
 * the shape is `JsonReport` below. Kept as it is, because a later scan recognises
 * saved shipbelt reports by it.
 */
export const JSON_SCHEMA = "https://github.com/grhr0/shipbelt/schema/report-v1";

export interface JsonOptions {
  lang: Lang;
  /** Files the caller couldn't read (listed in `notChecked`). */
  unread?: UnreadFile[];
  /** The caller stopped reading the project early (a file-count or size limit): sets `truncated`. */
  truncated?: boolean;
}

export interface JsonFinding {
  ruleId: string;
  severity: Severity;
  file: string;
  line: number;
  column: number;
  /** The offending line, with any secret masked. */
  excerpt: string;
  /** The masked secret, when the finding is about one. Never the full value. */
  secret?: string;
  variant?: string;
  vars: Record<string, string>;
  title: string;
  what: string;
  impact: string;
  fix: string[];
  rotate?: string;
  prompts: { generic: string; builder: string; agent: string };
  references: Reference[];
}

export interface JsonReport {
  schema: typeof JSON_SCHEMA;
  tool: { name: "shipbelt"; version: string };
  lang: Lang;
  summary: { critical: number; warning: number; filesScanned: number };
  findings: JsonFinding[];
  manualChecks: { id: string; title: string; body: string; sources?: Reference[] }[];
  /** Rule ids that ran. */
  rules: string[];
  hadGitInfo: boolean;
  /** Files that were found but not read (too large or unreadable): the scan says nothing about them. */
  notChecked: UnreadFile[];
  /**
   * Present (and true) only when the caller stopped reading the project early (a file-count
   * or size limit): files after that point were never scanned and aren't in `notChecked`.
   */
  truncated?: true;
  /** Checks that crashed or timed out: problems they look for may be missing. */
  errors: ScanError[];
}

/** The JSON report as an object (keys always in the same order). */
export function jsonReport(result: ScanResult, options: JsonOptions): JsonReport {
  const { lang } = options;
  const counts = countBySeverity(result);
  return {
    schema: JSON_SCHEMA,
    tool: { name: "shipbelt", version: VERSION },
    lang,
    summary: { critical: counts.critical, warning: counts.warning, filesScanned: result.stats.filesScanned },
    findings: resolveAll(result, lang).map((r) => {
      const f = r.finding;
      return {
        ruleId: f.ruleId,
        severity: f.severity,
        file: f.file,
        line: f.line,
        column: f.column,
        excerpt: f.excerpt,
        ...(f.secret ? { secret: f.secret } : {}),
        ...(f.variant ? { variant: f.variant } : {}),
        vars: { ...f.vars },
        title: r.title,
        what: r.what,
        impact: r.impact,
        fix: r.fix,
        ...(r.rotate ? { rotate: r.rotate } : {}),
        prompts: { generic: r.prompts.generic, builder: r.prompts.builder, agent: r.prompts.agent },
        references: r.rule.references.map((ref) => ({ label: ref.label, url: ref.url })),
      };
    }),
    manualChecks: MANUAL_CHECKS.map((check) => ({
      id: check.id,
      title: check.title[lang],
      body: check.body[lang],
      ...(check.sources ? { sources: check.sources.map((ref) => ({ label: ref.label, url: ref.url })) } : {}),
    })),
    rules: [...result.rules],
    hadGitInfo: result.hadGitInfo,
    notChecked: (options.unread ?? []).map((file) => ({ path: file.path, reason: file.reason })),
    ...(options.truncated ? { truncated: true as const } : {}),
    errors: scanErrors(result).map((error) => ({ ruleId: error.ruleId, reason: error.reason, message: error.message })),
  };
}

/** The JSON report as text (2-space indent, trailing newline). Its shape is `JsonReport`. */
export function renderJson(result: ScanResult, options: JsonOptions): string {
  return JSON.stringify(jsonReport(result, options), null, 2) + "\n";
}
