export type Lang = "en" | "pl";

/** Text in both report languages. `{name}` placeholders are filled from a finding's `vars`. */
export interface LocalizedText {
  en: string;
  pl: string;
}

export type Severity = "critical" | "warning";

/** One file of the scanned project. `path` is relative, always with forward slashes. */
export interface SourceFile {
  path: string;
  content: string;
}

/**
 * Where a file's code ends up:
 * - `build`: compiled output that is served to browsers (dist/, .next/static/ …),
 * - `client`: source that runs in the browser,
 * - `server`: source that only runs on a server or in a function,
 * - `env`: an environment file (.env, .env.local …),
 * - `unknown`: anything we cannot place with confidence.
 */
export type FileKind = "build" | "client" | "server" | "env" | "unknown";

export interface Finding {
  ruleId: string;
  severity: Severity;
  file: string;
  /** 1-based line number. */
  line: number;
  /** 1-based column number. */
  column: number;
  /** A short excerpt of the offending line, with any secret masked. */
  excerpt: string;
  /** The masked secret, when the finding is about one. */
  secret?: string;
  /** Which variant of the rule fired; selects variant texts (see `RuleText.variants`). */
  variant?: string;
  /** Values for `{placeholders}` in the rule's texts and prompts. */
  vars: Record<string, string>;
}

export interface Reference {
  label: string;
  url: string;
}

export interface RuleText {
  /** Short name of the problem. */
  title: LocalizedText;
  /** What the finding means, in plain words. */
  what: LocalizedText;
  /** What could happen, ideally tied to a real incident. */
  impact: LocalizedText;
  /** How to fix it. One step per array item. */
  fix: { en: string[]; pl: string[] };
  /** For leaked secrets: the step people skip. */
  rotate?: LocalizedText;
  /** Variant-specific overrides (keyed by `Finding.variant`). */
  variants?: Record<string, Partial<Omit<RuleText, "variants">>>;
}

/** Copy-paste prompts for AI coding tools. */
export interface FixPrompts {
  /** Works in any tool. */
  generic: LocalizedText;
  /** Chat-based builders: Lovable, Bolt, v0, Replit Agent. */
  builder: LocalizedText;
  /** Coding agents with file access: Cursor, Claude Code, Copilot, Windsurf. */
  agent: LocalizedText;
}

/**
 * What a check looks for, true for every finding it can report whatever its variant (unlike
 * `RuleText.title`, the title of the most severe case). Used where no single finding is in
 * view: the list of checks (`--list-rules`), SARIF rule metadata, "this check didn't finish".
 */
export interface RuleSummary {
  /** A short name of the check, e.g. "Secret written into code". */
  title: LocalizedText;
  /** One to three sentences on what it finds and when it is critical. */
  description: LocalizedText;
}

export interface Rule {
  id: string;
  /** Default severity; a finding may lower or raise it. */
  severity: Severity;
  summary: RuleSummary;
  text: RuleText;
  prompts: FixPrompts;
  /** Variant-specific prompt overrides (keyed by `Finding.variant`). */
  promptVariants?: Record<string, Partial<FixPrompts>>;
  references: Reference[];
  check(ctx: ScanContext): Finding[];
}

export interface ScanOptions {
  /**
   * Paths tracked by git (relative, forward slashes), when known. `null` when the
   * scan has no git information (e.g. a folder dropped into the browser).
   */
  gitTracked?: Set<string> | null;
  /**
   * Everything git reports as ignored and untracked, relative to the scan root with
   * forward slashes: files, and folders written with a trailing `/` (as
   * `git ls-files --others --ignored --exclude-standard --directory` prints them).
   * When given, git is the source of truth for `isGitIgnored` (parent folders'
   * .gitignore, .git/info/exclude, core.excludesFile). `null` or missing: the scan
   * reads the .gitignore files among the scanned files instead (the browser app).
   */
  gitIgnored?: Set<string> | null;
  /** The current time in milliseconds since 1970 (default `Date.now()`); rules read it as `ctx.now`. */
  now?: number;
  /** Only run these rule ids. */
  rules?: string[];
}

export interface ScanContext {
  files: ScannedFile[];
  gitTracked: Set<string> | null;
  /** True when git ignores `path` (see `ScanOptions.gitIgnored`), or else the scanned .gitignore files do. */
  isGitIgnored(path: string): boolean;
  /** The current time in milliseconds since 1970 (`ScanOptions.now`), so results don't depend on when tests run. */
  now: number;
  /** Build a finding at a character offset of a file, with an excerpt and masking applied. */
  findingAt(
    file: ScannedFile,
    index: number,
    init: Omit<Finding, "file" | "line" | "column" | "excerpt"> & { length?: number; maskValue?: string },
  ): Finding;
}

export interface ScannedFile extends SourceFile {
  kind: FileKind;
  /** Lowercased file name without directories. */
  name: string;
}

export interface ScanStats {
  filesScanned: number;
  filesSkipped: number;
  /** How many files of each kind were scanned. */
  kinds: Record<FileKind, number>;
}

export interface ScanResult {
  /** Format version of this object (JSON output). */
  version: 1;
  findings: Finding[];
  stats: ScanStats;
  /** Rule ids that ran. */
  rules: string[];
  /** Whether git information was available (affects the .env rule). */
  hadGitInfo: boolean;
  /** Checks that crashed or ran out of time: their problems were not looked for. */
  errors: ScanError[];
}

/** A check that did not run to the end. Reports should say so, so a clean result isn't trusted blindly. */
export interface ScanError {
  ruleId: string;
  /** `crash`: the check threw an error (a bug in shipbelt). `timeout`: it ran longer than allowed. */
  reason: "crash" | "timeout";
  /** For bug reports. Secrets in it are masked. */
  message: string;
}
