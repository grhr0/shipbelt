import type { Lang, ScanResult } from "../types.js";

/**
 * Control characters, Unicode bidirectional overrides and line separators. File names
 * and excerpts come from untrusted projects: in a terminal these could move the
 * cursor or recolour the screen, and bidi overrides can make code read differently
 * from how it runs ("Trojan Source"). Renderers replace them with a visible mark.
 */
// eslint-disable-next-line no-control-regex
const UNSAFE_CHARS = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;

/**
 * Make untrusted text safe to print: unsafe characters become U+FFFD, tabs become
 * spaces, and newlines become spaces too unless `keepNewlines` is set.
 */
export function sanitize(text: string, keepNewlines = false): string {
  const safe = text.replace(/\r\n?/g, "\n").replace(UNSAFE_CHARS, "\uFFFD").replace(/\t/g, " ");
  return keepNewlines ? safe : safe.replace(/\n/g, " ");
}

/** Escape text for HTML element content and quoted attribute values (newlines are kept). */
export function escapeHtml(text: string): string {
  return sanitize(text, true).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

export function plural(lang: Lang, n: number, forms: { en: [string, string]; pl: [string, string, string] }): string {
  if (lang === "pl") {
    const [one, few, many] = forms.pl;
    if (n === 1) return one;
    const tens = n % 100;
    const units = n % 10;
    return units >= 2 && units <= 4 && (tens < 12 || tens > 14) ? few : many;
  }
  return n === 1 ? forms.en[0] : forms.en[1];
}

export interface Counts {
  critical: number;
  warning: number;
}

/**
 * A file (or folder) the caller found but couldn't read, so the scan never saw it (e.g. a
 * 6 MB bundle). Reports name these, so a clean result is never mistaken for a full one.
 */
export interface UnreadFile {
  path: string;
  reason: "too-large" | "unreadable";
}

export function countBySeverity(result: ScanResult): Counts {
  const counts: Counts = { critical: 0, warning: 0 };
  for (const f of result.findings) counts[f.severity]++;
  return counts;
}

/** Only http(s) links are rendered as links. */
export function isWebUrl(url: string): boolean {
  return /^https?:\/\/[^\s"'<>]+$/i.test(url);
}

/** Words, keeping short `code spans` in one piece so commands stay copyable. */
function splitWords(text: string, max: number): string[] {
  const out: string[] = [];
  for (const token of text.match(/(?:[^ `]*`[^`]*`)+[^ ]*|[^ ]+/g) ?? []) {
    if (token.includes(" ") && token.length > max) out.push(...token.split(/ +/).filter(Boolean));
    else out.push(token);
  }
  return out;
}

/** Wrap `text` to `width` columns; every line starts with `indent`. Long words are kept whole. */
export function wrap(text: string, width: number, indent = "", firstIndent = indent): string[] {
  const words = splitWords(text, Math.floor((width - indent.length) * 0.6));
  const lines: string[] = [];
  let line = firstIndent;
  let empty = true;
  for (const word of words) {
    const lead = lines.length === 0 ? firstIndent : indent;
    if (!empty && line.length + 1 + word.length > width) {
      lines.push(line);
      line = indent + word;
    } else {
      line = empty ? lead + word : line + " " + word;
    }
    empty = false;
  }
  if (!empty || lines.length === 0) lines.push(line);
  return lines;
}

/**
 * 64-bit FNV-1a over the UTF-8 bytes of `text`, as 16 hex digits. Deterministic and
 * available everywhere (no node:crypto), which is all a SARIF fingerprint needs.
 */
export function fnv1a64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let hash = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;
  for (const b of bytes) {
    hash ^= BigInt(b);
    hash = (hash * prime) & mask;
  }
  return hash.toString(16).padStart(16, "0");
}
