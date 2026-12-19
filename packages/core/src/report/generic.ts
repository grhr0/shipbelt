import type { Lang, LocalizedText, Rule } from "../types.js";

// Rule-level texts (SARIF rule help, the list of checks, "this check didn't finish")
// can't name a file or a key, so their templates are made generic here.

/** Generic words for placeholders that many rules use. Anything else can't be phrased generically. */
const GENERIC: Record<Lang, Record<string, string>> = {
  en: {
    file: "this file",
    variable: "a variable",
    prefix: "a public prefix",
    envName: "API_SECRET_KEY",
    secret: "the key",
    rotateWhere: "the provider's dashboard",
    things: "data",
  },
  pl: {
    file: "ten plik",
    variable: "zmienna",
    prefix: "publicznego prefiksu",
    envName: "API_SECRET_KEY",
    secret: "klucz",
    rotateWhere: "panel dostawcy",
    rotateWherePl: "panel dostawcy",
    things: "dane",
    thingsPl: "dane",
  },
};

const PLACEHOLDER = /\{([a-zA-Z]+)\}/g;

function fillGeneric(text: string, lang: Lang): string {
  let out = text
    .replace(/\{file\}:\{line\}/g, "{file}")
    // "(line {line})", "({format})", "({rotateWhere})": details that only make sense for one finding.
    .replace(/\s*\((?:line |linia )?\{[a-zA-Z]+\}\)/g, "")
    // "Secret in browser code: {provider}", "use it as you: {abuse}."
    .replace(/:\s*\{[a-zA-Z]+\}(?=[.!?]?(?:\s|$))/g, "");
  if (lang === "pl") {
    out = out
      .replace(/\b([Ww]) pliku \{file\}/g, "$1 tym pliku")
      .replace(/\b(z|ze|do|od|samego) pliku \{file\}/g, "$1 tego pliku")
      .replace(/\bPlik \{file\}/g, "Ten plik")
      .replace(/\bplik \{file\}/g, "ten plik")
      .replace(/([Zz]mienn\w*) \{variable\}/g, "$1");
  }
  out = out.replace(PLACEHOLDER, (whole, name: string, offset: number, all: string) => {
    const value = GENERIC[lang][name];
    if (value === undefined) return whole;
    return /(^|[.!?]\s+)$/.test(all.slice(0, offset)) ? value.charAt(0).toUpperCase() + value.slice(1) : value;
  });
  return out;
}

function tidy(text: string): string {
  return text
    .replace(/ {2,}/g, " ")
    .replace(/ ([.,;:!?])(?=\s|$)/g, "$1")
    .replace(/^\s*([a-ząćęłńóśźż])/, (_, ch: string) => ch.toUpperCase())
    .trim();
}

/**
 * Rule-level texts can't name a file or a key: they are shared by every alert of the
 * rule. This turns a rule text template into a generic one ("{file} contains …" →
 * "This file contains …"). Placeholders it can't phrase generically are dropped from
 * titles, and in longer texts the whole sentence that holds one is left out, so the
 * result never reads garbled. The alert message itself carries the specific text.
 */
export function genericText(template: string, lang: Lang, kind: "title" | "prose" | "step" = "prose"): string {
  if (kind === "title") return tidy(fillGeneric(template, lang).replace(PLACEHOLDER, ""));
  const sentences = template.split(/(?<=[.!?])\s+(?=[A-ZĄĆĘŁŃÓŚŹŻ0-9"„({])/);
  const generic = sentences.map((sentence) => (/`[^`]*\{[a-zA-Z]+\}[^`]*`/.test(sentence) ? "{?}" : fillGeneric(sentence, lang)));
  const kept = generic.filter((sentence) => !/\{[a-zA-Z?]+\}/.test(sentence));
  // A fix step with a sentence missing would be confusing: leave out the whole step.
  if (kind === "step" && kept.length < generic.length) return "";
  return tidy(kept.join(" "));
}

export function pick(text: LocalizedText, lang: Lang): string {
  return text[lang] || text.en;
}

/**
 * A rule's name that fits every finding it reports, e.g. "Secret written into code" (see
 * `Rule.summary`): the list of checks, SARIF rule metadata, "this check didn't finish".
 */
export function genericRuleTitle(rule: Rule, lang: Lang): string {
  return pick(rule.summary.title, lang) || rule.id;
}

/**
 * What a check looks for, in one language, true for every variant it reports: a short
 * title and a description of one to three sentences. For `--list-rules` and other places
 * that describe a check rather than a finding.
 */
export function ruleSummary(rule: Rule, lang: Lang): { title: string; description: string } {
  return { title: genericRuleTitle(rule, lang), description: pick(rule.summary.description, lang) };
}
