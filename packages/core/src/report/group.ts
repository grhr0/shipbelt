import type { ResolvedFinding } from "../text.js";
import type { Lang } from "../types.js";
import { morePlacesPhrase, morePlacesPrompt, R, tr } from "./strings.js";

/**
 * Findings of one check that need the same fix: the first is explained in full, the
 * others only need their place listed (18 tables without Row Level Security are one
 * problem, not 18 pages of the same text).
 */
export interface FindingGroup {
  /** The finding that is shown in full. */
  first: ResolvedFinding;
  /** The other places with the same problem, in report order. */
  more: ResolvedFinding[];
  /** "Same problem in 3 more places", in the report language (empty without `more`). */
  moreLabel: string;
  /** The first finding's prompts, extended to cover every place in the group. */
  prompts: ResolvedFinding["prompts"];
}

/**
 * Variables that only say *where* a finding is (a table, a variable, a database path).
 * Findings that differ only in these get the same explanation and fix. Every other
 * variable (a provider, a Firebase service, the operations a policy allows) changes the
 * advice, so it keeps findings apart; a variable a new rule adds keeps them apart too,
 * which can only mean less grouping, never wrong advice.
 */
const PLACE_VARS = new Set(["table", "tableSql", "evidence", "evidencePl", "policy", "variable", "suggested", "path", "pathPl"]);

/** At most this many places are named in a merged prompt; the rest are counted. */
const MAX_PLACES_IN_PROMPT = 30;

function groupKey(item: ResolvedFinding): string {
  const f = item.finding;
  const vars = Object.keys(f.vars)
    .filter((name) => !PLACE_VARS.has(name))
    .sort()
    .map((name) => `${name}=${f.vars[name]}`);
  // Each leaked key needs its own "replace the key" step, so findings join only when that
  // step is the same (the same key, or a step that doesn't depend on the place).
  return [f.ruleId, f.severity, f.variant ?? "", f.secret ?? "", item.rotate ?? "", ...vars].join("\u0000");
}

function placeList(items: ResolvedFinding[], lang: Lang): string {
  const named = items.slice(0, MAX_PLACES_IN_PROMPT).map((item) => `${item.finding.file}:${item.finding.line}`);
  const rest = items.length - named.length;
  return rest > 0 ? `${named.join(", ")} ${tr(R.andMore, lang, { n: String(rest) })}` : named.join(", ");
}

/** Prompts that cover every place of a group. Builder prompts never name files, so they only count them. */
function mergedPrompts(first: ResolvedFinding, more: ResolvedFinding[], lang: Lang): ResolvedFinding["prompts"] {
  if (!more.length) return first.prompts;
  const also = tr(R.promptAlsoIn, lang, { places: placeList(more, lang) });
  const add = (prompt: string, extra: string) => (prompt ? `${prompt}\n\n${extra}` : prompt);
  return {
    generic: add(first.prompts.generic, also),
    builder: add(first.prompts.builder, morePlacesPrompt(more.length, lang)),
    agent: add(first.prompts.agent, also),
  };
}

/** Group findings that need the same fix, keeping the report order of their first finding. */
export function groupFindings(resolved: ResolvedFinding[], lang: Lang): FindingGroup[] {
  const byKey = new Map<string, ResolvedFinding[]>();
  for (const item of resolved) {
    const key = groupKey(item);
    const list = byKey.get(key);
    if (list) list.push(item);
    else byKey.set(key, [item]);
  }
  return [...byKey.values()].map(([first, ...more]) => ({
    first: first!,
    more,
    moreLabel: more.length ? morePlacesPhrase(more.length, lang) : "",
    prompts: mergedPrompts(first!, more, lang),
  }));
}
