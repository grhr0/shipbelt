import {
  baseName,
  classifyFile,
  isShipbeltReport,
  looksBinary,
  MAX_FILE_BYTES,
  normalizePath,
  projectLayout,
  shouldSkipPath,
} from "./classify.js";
import { ignoreMatcher } from "./ignore-files.js";
import { maskAll, withBackupSpans } from "./backup-mask.js";
import { maskSecret, maskSensitive, maskSpan, sensitiveSpans, type SensitiveOptions, type Span } from "./secrets.js";
import { RULES } from "./rules/index.js";
import type { FileKind, Finding, Rule, ScanContext, ScanError, ScannedFile, ScanOptions, ScanResult, SourceFile } from "./types.js";

/** Where each line of a text starts. */
function lineStarts(content: string): number[] {
  const starts = [0];
  for (let i = content.indexOf("\n"); i !== -1; i = content.indexOf("\n", i + 1)) starts.push(i + 1);
  return starts;
}

/** Line and column (both 1-based) of a character offset, given where the lines start. */
function position(starts: number[], index: number): { line: number; column: number } {
  // The last line that starts at or before `index`.
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid]! <= index) lo = mid;
    else hi = mid - 1;
  }
  return { line: lo + 1, column: index - starts[lo]! + 1 };
}

/** Line and column (both 1-based) of a character offset. */
export function lineColumn(content: string, index: number): { line: number; column: number } {
  return position(lineStarts(content), index);
}

const EXCERPT_RADIUS = 60;
/** How far around a finding the line is searched for secrets to mask (minified lines are huge). */
const MASK_RADIUS = 2000;
/** A key cut by the edge of that stretch is followed this far, so no short piece of it escapes masking. */
const TOKEN_REACH = 200;
const TOKEN_CHAR = /[A-Za-z0-9+/=_.-]/;
/** Files whose bare `name: value` and `NAME=value` lines hold values rather than code. */
const CONFIG_EXT = /\.(?:ya?ml|toml|ini|cfg|conf|properties|mk|npmrc|yarnrc|netrc|pgpass|pypirc)$/i;
const CONFIG_NAME = /^(?:gnu)?makefile$/i;
/** Dockerfiles (`Dockerfile`, `Dockerfile.prod`, `api.dockerfile`, `Containerfile`), shell scripts and Procfiles: `NAME=value` sets a value. */
const SHELL_EXT = /\.(?:sh|bash|zsh|ksh|fish|bat|cmd|ps1|envrc|bashrc|zshrc|profile|bash_profile|(?:docker|container)file)$/i;
const SHELL_NAME = /^(?:(?:docker|container)file(?:\..+)?|procfile)$/i;

/** How a file's bare `NAME=value` pairs are read for masking (see `SensitiveOptions`). */
function valueSyntax(file: ScannedFile): { config: boolean; shell: boolean } {
  const name = baseName(file.path);
  return {
    config: file.kind === "env" || CONFIG_EXT.test(file.path) || CONFIG_NAME.test(name),
    shell: SHELL_EXT.test(file.path) || SHELL_NAME.test(name),
  };
}

export interface ExcerptOptions {
  /** A value to mask wherever it appears, whatever it looks like. */
  secret?: string;
  /** The file is an .env file or another config format (see `SensitiveOptions.config`). */
  config?: boolean;
  /** The file is a Dockerfile or a shell script (see `SensitiveOptions.shell`). */
  shell?: boolean;
}

/** Where a stretch of the line starts or ends: moved outwards so it doesn't cut a key in two. */
function edge(content: string, at: number, limit: number, step: -1 | 1): number {
  let i = at;
  const stop = at + step * TOKEN_REACH;
  while (i !== limit && i !== stop && TOKEN_CHAR.test(content[step === -1 ? i - 1 : i]!)) i += step;
  return i;
}

/** Map an offset in a text to the same place after `spans` were masked. */
function mapOffset(index: number, spans: { span: Span; masked: number }[], end: boolean): number {
  let shift = 0;
  for (const { span, masked } of spans) {
    if (index <= span.start) break;
    if (index < span.end) return span.start + shift + (end ? masked : 0);
    shift += masked - (span.end - span.start);
  }
  return index + shift;
}

/**
 * The line around `index`, cut to a readable length. Every secret on it is masked, not
 * only the one the finding is about: keys in known formats, long random tokens (such as
 * an AWS secret access key next to its AKIA id), passwords in URLs and values of
 * secret-named keys, and then whatever else looks like a secret on its own (see
 * backup-mask.ts). Every excerpt of every report is made here.
 */
/**
 * The named rules' spans of `content.slice(start, end)`. A value can be named on the lines
 * above it (`- name: DB_PASSWORD` then `value: …` in Kubernetes, a .netrc entry over three
 * lines), so up to two short lines before a whole line are read with it.
 */
function namedSpans(content: string, start: number, end: number, lineStart: number, options: SensitiveOptions): Span[] {
  let from = start;
  if (start === lineStart) {
    for (let n = 0; n < 2 && from > 0; n++) {
      const above = content.lastIndexOf("\n", from - 2) + 1;
      if (start - above > 500) break;
      from = above;
    }
  }
  if (from === start) return sensitiveSpans(content.slice(start, end), options);
  const shift = start - from;
  return sensitiveSpans(content.slice(from, end), options)
    .filter((span) => span.end > shift)
    .map((span) => ({ ...span, start: Math.max(0, span.start - shift), end: span.end - shift }));
}

export function excerptAt(content: string, index: number, length: number, options: string | ExcerptOptions = {}): string {
  const { secret, config, shell } = typeof options === "string" ? { secret: options, config: false, shell: false } : options;
  const lineStart = content.lastIndexOf("\n", index - 1) + 1;
  let lineEnd = content.indexOf("\n", index);
  if (lineEnd === -1) lineEnd = content.length;
  const start = edge(content, Math.max(lineStart, index - MASK_RADIUS), lineStart, -1);
  const end = edge(content, Math.min(lineEnd, index + length + MASK_RADIUS), lineEnd, 1);

  const text = content.slice(start, end);
  // The named rules first, then the backup layer for whatever still looks like a secret on its own.
  const named = namedSpans(content, start, end, lineStart, { config, shell, ...(secret ? { value: secret } : {}) });
  const spans = withBackupSpans(text, named).map((span) => ({
    span,
    masked: maskSpan(text, span).length,
  }));
  let masked = "";
  let last = 0;
  for (const { span } of spans) {
    masked += text.slice(last, span.start) + maskSpan(text, span);
    last = span.end;
  }
  masked += text.slice(last);
  const at = mapOffset(index - start, spans, false);
  const atEnd = Math.max(at, mapOffset(index - start + length, spans, true));

  let from = 0;
  let to = masked.length;
  let prefix = start > lineStart ? "…" : "";
  let suffix = end < lineEnd ? "…" : "";
  if (to - from > EXCERPT_RADIUS * 2 + (atEnd - at)) {
    from = Math.max(0, at - EXCERPT_RADIUS);
    to = Math.min(masked.length, atEnd + EXCERPT_RADIUS);
    if (from > 0) prefix = "…";
    if (to < masked.length) suffix = "…";
  }
  return (prefix + masked.slice(from, to).replace(/\t/g, "  ").trim() + suffix).slice(0, 400);
}

// ---------------------------------------------------------------------------
// Ignore files
// ---------------------------------------------------------------------------

// .gitignore (when git itself can't be asked) and .shipbeltignore use `ignoreMatcher` (ignore-files.ts).

/**
 * What git reports as ignored, as files and folders (`dir/`): a path counts when it or
 * any folder above it is listed. Git knows every source (parent folders' .gitignore,
 * .git/info/exclude, core.excludesFile), so its answer replaces the guess from the files.
 */
function gitIgnoredSet(list: Set<string>): (path: string) => boolean {
  const set = new Set([...list].map((p) => normalizePath(p)));
  return (path: string) => {
    if (set.has(path)) return true;
    for (let i = path.indexOf("/"); i !== -1; i = path.indexOf("/", i + 1)) {
      if (set.has(path.slice(0, i + 1))) return true;
    }
    return false;
  };
}

const INLINE_IGNORE = /shipbelt-ignore/;
/** The marker in a comment at the very end of a line: `… // shipbelt-ignore`, `<!-- shipbelt-ignore -->`. */
const TRAILING_IGNORE = /(?:\/\/|\/\*|#|<!--|--)[ \t]*shipbelt-ignore\b[^\n]{0,40}$/;

/** A finding is silenced by `shipbelt-ignore` on its own line or the line above. */
function isSilenced(file: ScannedFile, starts: number[], line: number): boolean {
  const lineText = (n: number) => (n < 1 || n > starts.length ? "" : file.content.slice(starts[n - 1], (starts[n] ?? file.content.length + 1) - 1));
  const own = lineText(line);
  const above = lineText(line - 1);
  // A minified line can hold the word anywhere (a bundled copy of these docs, say), so on a
  // line of 2,000 characters or more only a comment at its very end counts.
  const ownSilenced = own.length < 2000 ? INLINE_IGNORE.test(own) : TRAILING_IGNORE.test(own.slice(-200).trimEnd());
  return ownSilenced || (above.length < 2000 && /shipbelt-ignore-next-line/.test(above));
}

// ---------------------------------------------------------------------------
// Running the rules
// ---------------------------------------------------------------------------

/** Longest a single check may run. It is stopped at the next file it reads after that. */
export const RULE_TIME_LIMIT_MS = 60_000;

class RuleTimeout extends Error {}

/**
 * The scanned files as a check sees them: reading one more file after the time limit
 * stops the check. JavaScript can't interrupt a running function, so this is how a
 * check that is slow on a huge project ends without taking the whole scan with it.
 */
function timedFiles(files: ScannedFile[], deadline: number): ScannedFile[] {
  return new Proxy(files, {
    get(target, key, receiver) {
      if (typeof key === "string" && /^\d+$/.test(key) && Date.now() > deadline) throw new RuleTimeout();
      return Reflect.get(target, key, receiver) as unknown;
    },
  });
}

/** Run one check; a crash or a timeout skips it and is reported instead of ending the scan. */
function runRule(rule: Rule, ctx: ScanContext): { findings: Finding[]; error?: ScanError } {
  try {
    return { findings: rule.check({ ...ctx, files: timedFiles(ctx.files, Date.now() + RULE_TIME_LIMIT_MS) }) };
  } catch (error) {
    if (error instanceof RuleTimeout) return { findings: [], error: { ruleId: rule.id, reason: "timeout", message: `Stopped after ${RULE_TIME_LIMIT_MS / 1000} s` } };
    // Error messages can quote the input (JSON.parse does): mask it and keep it short.
    const message = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
    return { findings: [], error: { ruleId: rule.id, reason: "crash", message: maskSensitive(message.slice(0, 300)) } };
  }
}

const SEVERITY_ORDER = { critical: 0, warning: 1 } as const;

/**
 * A finding's vars with every secret masked as in excerpts. Messages quote text from the
 * scanned files through them (a Firebase rule, a policy's or a table's name), and every
 * report prints messages, SARIF's included.
 */
function maskedVars(vars: Record<string, string>): Record<string, string> {
  let out: Record<string, string> | undefined;
  for (const [key, value] of Object.entries(vars)) {
    const masked = maskAll(value);
    if (masked !== value) (out ??= { ...vars })[key] = masked;
  }
  return out ?? vars;
}

/** Scan a project given as a list of files. Pure: no file system, no network. */
export function scan(input: SourceFile[], options: ScanOptions = {}): ScanResult {
  const normalized = input.map((f) => ({ path: normalizePath(f.path), content: f.content }));
  const userIgnored = ignoreMatcher(normalized, ".shipbeltignore");
  const layout = projectLayout(normalized);
  const kinds: Record<FileKind, number> = { build: 0, client: 0, server: 0, env: 0, unknown: 0 };
  const files: ScannedFile[] = [];
  let skipped = 0;
  for (const f of normalized) {
    if (
      shouldSkipPath(f.path) ||
      f.content.length > MAX_FILE_BYTES ||
      looksBinary(f.content) ||
      userIgnored(f.path) ||
      isShipbeltReport(f)
    ) {
      skipped++;
      continue;
    }
    const kind = classifyFile(f, layout);
    kinds[kind]++;
    files.push({ ...f, kind, name: baseName(f.path) });
  }

  // Line starts are worked out once per file: a generated migration or a bundle can hold
  // thousands of findings, and finding each one's line from the top would take minutes.
  const startsCache = new WeakMap<SourceFile, number[]>();
  const startsOf = (file: SourceFile) => {
    let starts = startsCache.get(file);
    if (!starts) startsCache.set(file, (starts = lineStarts(file.content)));
    return starts;
  };

  const ctx: ScanContext = {
    files,
    gitTracked: options.gitTracked ?? null,
    isGitIgnored: options.gitIgnored ? gitIgnoredSet(options.gitIgnored) : ignoreMatcher(normalized, ".gitignore"),
    now: options.now ?? Date.now(),
    findingAt(file, index, init) {
      const { length = 0, maskValue, ...rest } = init;
      const { line, column } = position(startsOf(file), index);
      const syntax = valueSyntax(file);
      return {
        ...rest,
        file: file.path,
        line,
        column,
        excerpt: excerptAt(file.content, index, length, { ...syntax, ...(maskValue ? { secret: maskValue } : {}) }),
        ...(maskValue ? { secret: maskSecret(maskValue) } : {}),
      };
    },
  };

  const rules = options.rules ? RULES.filter((r) => options.rules!.includes(r.id)) : RULES;
  const order = new Map(RULES.map((r, i) => [r.id, i]));
  const seen = new Set<string>();
  const findings: Finding[] = [];
  const errors: ScanError[] = [];
  const byPath = new Map(files.map((f) => [f.path, f]));
  for (const rule of rules) {
    const run = runRule(rule, ctx);
    if (run.error) errors.push(run.error);
    for (const finding of run.findings) {
      const file = byPath.get(finding.file);
      if (file && isSilenced(file, startsOf(file), finding.line)) continue;
      // What tells two places on one line apart: two variables, tables, policies or open Firebase paths.
      const { variable = "", table = "", policy = "", path = "" } = finding.vars;
      const key = [finding.ruleId, finding.file, finding.line, finding.secret ?? "", finding.variant ?? "", variable, table, policy, path].join("|");
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({ ...finding, vars: maskedVars(finding.vars) });
    }
  }
  findings.sort(
    (a, b) =>
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
      (order.get(a.ruleId) ?? 0) - (order.get(b.ruleId) ?? 0) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  );

  return {
    version: 1,
    findings,
    stats: { filesScanned: files.length, filesSkipped: skipped, kinds },
    rules: rules.map((r) => r.id),
    hadGitInfo: ctx.gitTracked !== null,
    errors,
  };
}

/** Whether any finding is at or above the given severity. */
export function hasFindingsAtLeast(result: ScanResult, level: "critical" | "warning"): boolean {
  return result.findings.some((f) => SEVERITY_ORDER[f.severity] <= SEVERITY_ORDER[level]);
}
