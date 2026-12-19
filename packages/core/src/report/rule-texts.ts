// Report helpers that need the rules' texts. They are kept apart from strings.ts and
// util.ts because the web app's first screen imports those for its summary sentence,
// and the rules (most of the code) should load only with the report itself.
import { ruleById } from "../rules/index.js";
import { resolveFinding, type ResolvedFinding } from "../text.js";
import type { Lang, Rule, ScanError, ScanResult, Severity } from "../types.js";
import { genericRuleTitle } from "./generic.js";
import { R, tr, unreadReason } from "./strings.js";
import type { UnreadFile } from "./util.js";

/** A finding with its texts in one language. Findings of unknown rules get placeholder texts. */
export function resolveAll(result: ScanResult, lang: Lang): ResolvedFinding[] {
  return result.findings.map((finding) => {
    const rule = ruleById(finding.ruleId) ?? unknownRule(finding.ruleId, finding.severity);
    return resolveFinding(rule, finding, lang);
  });
}

function unknownRule(id: string, severity: Severity): Rule {
  return {
    id,
    severity,
    summary: { title: { en: id, pl: id }, description: { en: "", pl: "" } },
    text: { title: { en: id, pl: id }, what: { en: "", pl: "" }, impact: { en: "", pl: "" }, fix: { en: [], pl: [] } },
    prompts: { generic: { en: "", pl: "" }, builder: { en: "", pl: "" }, agent: { en: "", pl: "" } },
    references: [],
    check: () => [],
  };
}

/** At most this many unread files are named in a report; the rest are counted. */
const MAX_UNREAD_LISTED = 20;

/** "The check “…” stopped with an error (…)", naming the check by its title. */
export function failedCheckLine(error: ScanError, lang: Lang): string {
  const rule = ruleById(error.ruleId);
  const title = rule ? genericRuleTitle(rule, lang) : error.ruleId;
  return tr(error.reason === "timeout" ? R.checkTimedOut : R.checkCrashed, lang, { title });
}

/**
 * The "Not checked" list: each check that didn't finish, then "dist/app.js (over 5 MB)"
 * for each unread file and "and 3 more" (unsanitized: renderers escape them), then the
 * rest of the project when the caller stopped reading early (`truncated`).
 */
export function notCheckedLines(unread: UnreadFile[], errors: ScanError[], lang: Lang, truncated = false): string[] {
  const lines = errors.map((error) => failedCheckLine(error, lang));
  lines.push(...unread.slice(0, MAX_UNREAD_LISTED).map((file) => `${file.path} (${unreadReason(file, lang)})`));
  if (unread.length > MAX_UNREAD_LISTED) lines.push(tr(R.andMore, lang, { n: String(unread.length - MAX_UNREAD_LISTED) }));
  if (truncated) lines.push(tr(R.truncated, lang));
  return lines;
}
