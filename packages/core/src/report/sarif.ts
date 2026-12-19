import { UI } from "../i18n.js";
import { VERSION } from "../version.js";
import { ruleById } from "../rules/index.js";
import type { Lang, Rule, ScanResult } from "../types.js";
import { ruleSummary } from "./generic.js";
import { mdRich, mdText } from "./markdown.js";
import { failedCheckLine, resolveAll } from "./rule-texts.js";
import { R, scanErrors, tr, unreadReason } from "./strings.js";
import { fnv1a64, isWebUrl, type UnreadFile } from "./util.js";

export interface SarifOptions {
  /** Language of messages and rule help (default: English, like GitHub's interface). */
  lang?: Lang;
  /**
   * Prefix for every file path, so paths are relative to the repository root when the
   * scanned folder is a subfolder (e.g. `apps/web/`). GitHub needs repository-relative paths.
   */
  uriPrefix?: string;
  /** Files the caller couldn't read: reported as tool notifications, so nobody takes silence for a clean file. */
  unread?: UnreadFile[];
  /** The caller stopped reading the project early (a file-count or size limit): reported as a notification. */
  truncated?: boolean;
}

const INFORMATION_URI = "https://github.com/grhr0/shipbelt";

/** Percent-encode each path segment, keeping the slashes. */
function toUri(path: string, prefix: string): string {
  const base = prefix ? prefix.replace(/\\/g, "/").replace(/^\.?\/+/, "").replace(/\/*$/, "/") : "";
  return (base + path)
    .split("/")
    .filter((segment, i, all) => segment !== "" || i === all.length - 1)
    .map((segment) => encodeURIComponent(segment))
    .join("/");
}

function pascalCase(id: string): string {
  return id.replace(/(^|[-_])([a-z0-9])/g, (_, __, ch: string) => ch.toUpperCase());
}

/**
 * Rule metadata. GitHub shows it next to every alert of the rule, whatever the alert's case
 * (a key in browser code or in server code, a table without RLS or a too-open policy), so it
 * only says what the check looks for (`Rule.summary`). Each alert's message holds the texts
 * of its own case.
 */
function ruleDescriptor(rule: Rule, lang: Lang) {
  const { title, description } = ruleSummary(rule, lang);
  const links = rule.references.filter((ref) => isWebUrl(ref.url));
  const note =
    lang === "pl"
      ? "Treść każdego alertu opisuje jego konkretny przypadek: gdzie jest problem, co może się stać i jak to naprawić, a także podaje prompt dla narzędzi AI."
      : "Each alert's message describes its own case: where the problem is, what could happen and how to fix it, with a prompt for AI coding tools.";

  const text = [description, note];
  if (links.length) text.push(`${UI.learnMore[lang]}:\n${links.map((ref) => `- ${ref.label}: ${ref.url}`).join("\n")}`);

  const md = [mdRich(description), `_${mdText(note)}_`];
  if (links.length) md.push(`**${UI.learnMore[lang]}:**\n\n${links.map((ref) => `- [${mdText(ref.label)}](${ref.url.replace(/[()\s]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0"))})`).join("\n")}`);

  return {
    id: rule.id,
    name: pascalCase(rule.id),
    shortDescription: { text: title.slice(0, 1024) },
    fullDescription: { text: description.slice(0, 1024) },
    help: { text: text.join("\n\n"), markdown: md.join("\n\n") },
    ...(links[0] ? { helpUri: links[0].url } : {}),
    defaultConfiguration: { level: rule.severity === "critical" ? "error" : "warning" },
    properties: { tags: ["security"] },
  };
}

/**
 * A SARIF 2.1.0 log for GitHub code scanning (and other SARIF viewers). Each alert's message
 * holds the specific explanation, fix steps and the generic AI prompt; rule help says what
 * the check looks for, in words that hold for every alert of the rule.
 */
export function sarifReport(result: ScanResult, options: SarifOptions = {}) {
  const lang = options.lang ?? "en";
  const prefix = options.uriPrefix ?? "";
  const resolved = resolveAll(result, lang);
  const ruleIds = [...new Set(result.findings.map((f) => f.ruleId))];
  const rules = ruleIds.map((id) => ruleById(id)).filter((rule): rule is Rule => !!rule);
  const index = new Map(rules.map((rule, i) => [rule.id, i]));
  const seen = new Map<string, number>();

  const results = resolved.map((r) => {
    const f = r.finding;
    const hash = fnv1a64([f.ruleId, f.file, f.variant ?? "", f.excerpt.replace(/\s+/g, ""), f.secret ?? ""].join("\u0000"));
    const occurrence = (seen.get(hash) ?? 0) + 1;
    seen.set(hash, occurrence);
    const message: string[] = [`${r.title}. ${r.what}`.trim()];
    if (r.impact) message.push(`${UI.whatCouldHappen[lang]}: ${r.impact}`);
    if (r.fix.length) message.push(`${UI.howToFix[lang]}:\n${r.fix.map((step, i) => `${i + 1}. ${step}`).join("\n")}`);
    if (r.rotate) message.push(`${UI.rotateTitle[lang]}: ${r.rotate}`);
    if (r.prompts.generic) message.push(`${tr(R.promptAny, lang)}:\n${r.prompts.generic}`);
    const ruleIndex = index.get(f.ruleId);
    return {
      ruleId: f.ruleId,
      ...(ruleIndex !== undefined ? { ruleIndex } : {}),
      level: f.severity === "critical" ? "error" : "warning",
      message: { text: message.join("\n\n") },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: toUri(f.file, prefix) },
            region: { startLine: Math.max(1, f.line), startColumn: Math.max(1, f.column) },
          },
        },
      ],
      partialFingerprints: { primaryLocationLineHash: `${hash}:${occurrence}` },
    };
  });

  // What the scan couldn't cover, so a viewer doesn't take "no alerts" for "nothing wrong".
  const errors = scanErrors(result);
  const notifications = [
    ...errors.map((error) => ({
      level: "error",
      message: { text: `${tr(R.notChecked, lang)}: ${failedCheckLine(error, lang)}` },
      associatedRule: { id: error.ruleId },
    })),
    ...(options.unread ?? []).map((file) => ({
      level: "warning",
      message: { text: `${tr(R.notChecked, lang)}: ${file.path} (${unreadReason(file, lang)})` },
      locations: [{ physicalLocation: { artifactLocation: { uri: toUri(file.path, prefix) } } }],
    })),
    ...(options.truncated ? [{ level: "warning", message: { text: `${tr(R.notChecked, lang)}: ${tr(R.truncated, lang)}` } }] : []),
  ];

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "shipbelt",
            version: VERSION,
            semanticVersion: VERSION,
            informationUri: INFORMATION_URI,
            rules: rules.map((rule) => ruleDescriptor(rule, lang)),
          },
        },
        invocations: [{ executionSuccessful: errors.length === 0, toolExecutionNotifications: notifications }],
        columnKind: "utf16CodeUnits",
        results,
      },
    ],
  };
  return sarif;
}

/** The SARIF log as text (2-space indent, trailing newline). */
export function renderSarif(result: ScanResult, options: SarifOptions = {}): string {
  return JSON.stringify(sarifReport(result, options), null, 2) + "\n";
}
