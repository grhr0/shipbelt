import { closeSync, constants, existsSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import {
  cleanSampleProject,
  hasFindingsAtLeast,
  ignoreMatcher,
  looksBinary,
  MAX_FILE_BYTES,
  renderHtml,
  renderJson,
  renderMarkdown,
  renderSarif,
  renderText,
  RULES,
  ruleSummary,
  SAMPLE_NAME,
  sampleProject,
  scan,
  summaryLine,
  VERSION,
  type Lang,
  type LocalizedText,
  type ScanResult,
  type SourceFile,
  type UnreadFile,
} from "@shipbelt/core";
import { langFromEnv, parseArgs, systemLocale, type CliOptions } from "./args.js";
import { gitFileInfo, gitInfo, isInside, real, workTreeRoot, type GitOptions } from "./git.js";
import { helpText } from "./help.js";
import { walk } from "./walk.js";

export interface Io {
  stdout(text: string): void;
  stderr(text: string): void;
  /** Folder that relative paths are resolved against. */
  cwd: string;
  env: Record<string, string | undefined>;
  /** Whether stdout is a terminal (colours are only used then). */
  isTTY: boolean;
  /** Terminal width, when known. */
  columns?: number;
  /**
   * The operating system's locale (e.g. "pl-PL"): the report language when no locale
   * variable (LC_ALL, LC_MESSAGES, LANG) is set, as in cmd and PowerShell on Windows.
   */
  locale?: string;
}

export function processIo(): Io {
  return {
    stdout: (text) => process.stdout.write(text),
    stderr: (text) => process.stderr.write(text),
    cwd: process.cwd(),
    env: process.env,
    locale: systemLocale(),
    isTTY: Boolean(process.stdout.isTTY),
    ...(process.stdout.columns ? { columns: process.stdout.columns } : {}),
  };
}

const M = {
  seeHelp: { en: "Run shipbelt --help to see the options.", pl: "Uruchom shipbelt --help, żeby zobaczyć dostępne opcje." },
  unknownRules: {
    en: "Unknown check: {ids}. Available checks: {all}.",
    pl: "Nieznane sprawdzenie: {ids}. Dostępne sprawdzenia: {all}.",
  },
  notFound: { en: "Can't find {path}.", pl: "Nie znaleziono: {path}." },
  cantRead: { en: "Can't read {path}: {reason}", pl: "Nie można odczytać {path}: {reason}" },
  cantWrite: { en: "Can't write the report to {path}: {reason}", pl: "Nie można zapisać raportu w {path}: {reason}" },
  outIsLink: {
    en: "{path} is a symbolic link, so shipbelt won't write the report there: it could overwrite a file outside this folder. Choose another file name.",
    pl: "{path} jest dowiązaniem symbolicznym, więc shipbelt nie zapisze tam raportu: mógłby nadpisać plik poza tym folderem. Wybierz inną nazwę pliku.",
  },
  demo: {
    en: 'Demo: scanning "{name}", a sample app with deliberate mistakes built into shipbelt. None of its keys is real.\n',
    pl: 'Demo: sprawdzam „{name}”, przykładową aplikację z celowymi błędami wbudowaną w shipbelt. Żaden z jej kluczy nie jest prawdziwy.\n',
  },
  truncated: {
    en: "Stopped reading after {max} files; the rest of the folder was not scanned. Scan a smaller folder (e.g. your app's folder) for a complete result.",
    pl: "Przerwano czytanie po {max} plikach; reszta folderu nie została sprawdzona. Żeby wynik był pełny, sprawdź mniejszy folder (np. folder samej aplikacji).",
  },
  saved: { en: "Report saved to {path}", pl: "Raport zapisano w {path}" },
  notEmpty: { en: "{path} already exists and is not empty.", pl: "{path} już istnieje i nie jest pusty." },
  wrote: { en: "Wrote {count} files to {path}", pl: "Zapisano pliki ({count}) w {path}" },
  crashed: {
    en: "shipbelt stopped because of an unexpected error: {reason}\nPlease report it at https://github.com/grhr0/shipbelt/issues",
    pl: "shipbelt zatrzymał się z powodu nieoczekiwanego błędu: {reason}\nZgłoś go na https://github.com/grhr0/shipbelt/issues",
  },
} satisfies Record<string, LocalizedText>;

function say(text: LocalizedText, lang: Lang, vars: Record<string, string> = {}): string {
  return (text[lang] || text.en).replace(/\{(\w+)\}/g, (whole, name: string) => vars[name] ?? whole);
}

/** Display a path the way the user typed it when possible. */
function displayPath(path: string, cwd: string): string {
  const rel = relative(cwd, path);
  return rel && !rel.startsWith("..") && !isAbsolute(rel) ? rel : path;
}

function writeSample(dir: string, files: SourceFile[], io: Io, lang: Lang): number {
  const target = resolve(io.cwd, dir);
  if (existsSync(target) && (!statSync(target).isDirectory() || readdirSync(target).length > 0)) {
    io.stderr(say(M.notEmpty, lang, { path: dir }) + "\n");
    return 2;
  }
  for (const file of files) {
    const path = resolve(target, file.path);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, file.content);
  }
  io.stdout(say(M.wrote, lang, { count: String(files.length), path: dir }) + "\n");
  return 0;
}

interface Target {
  files: SourceFile[];
  gitTracked: Set<string> | null;
  gitIgnored: Set<string> | null;
  uriPrefix: string;
  projectName: string;
  truncated: boolean;
  unread: UnreadFile[];
}

/** Where git may be looked for: this run's PATH (never its current folder). */
function gitOptions(io: Io): GitOptions {
  return io.env.PATH ? { path: io.env.PATH } : {};
}

/** A path relative to `from`, with forward slashes. */
function posixRelative(from: string, to: string): string {
  return relative(from, to).split(sep).join("/");
}

/**
 * The .gitignore files that apply to `start` from the folders above it, `start` included
 * when `self` is set: up to the repository's root when there is one, else up to the
 * folder shipbelt runs in (when `start` is inside it). Paths are relative to that top folder.
 */
function gitignoresAbove(start: string, cwd: string, self: boolean): { top: string; files: SourceFile[] } {
  const top = workTreeRoot(start) ?? (isInside(start, real(cwd)) ? real(cwd) : start);
  const files: SourceFile[] = [];
  if (!self && start === top) return { top, files };
  for (let dir = self ? start : dirname(start); ; dir = dirname(dir)) {
    const path = join(dir, ".gitignore");
    try {
      files.push({ path: posixRelative(top, path), content: readFileSync(path, "utf8") });
    } catch {
      // No .gitignore here (or it can't be read): nothing to apply.
    }
    if (dir === top || dirname(dir) === dir) break;
  }
  return { top, files };
}

/**
 * For a single file when git can't be asked (no trustworthy git, or not a repository):
 * whether a .gitignore file keeps it out of git. Like a folder scan, this reads the one
 * next to the file and those in the folders above it (see `gitignoresAbove`).
 */
function gitignoreCovers(target: string, cwd: string): boolean {
  // Real paths throughout: the repository root is one, and the walk up must reach it.
  const file = real(target);
  const { top, files } = gitignoresAbove(dirname(file), cwd, true);
  return ignoreMatcher(files, ".gitignore")(posixRelative(top, file));
}

/**
 * For a folder when git can't be asked: the scanned files that a .gitignore keeps out of
 * git, counting the .gitignore files above the folder as well as those inside it. `null`
 * when there are none above: the scan then reads the ones inside by itself.
 */
function gitignoredInFolder(target: string, cwd: string, files: SourceFile[]): Set<string> | null {
  const dir = real(target);
  const { top, files: above } = gitignoresAbove(dir, cwd, false);
  if (above.length === 0) return null;
  const prefix = posixRelative(top, dir);
  const inside = files.filter((f) => /(?:^|\/)\.gitignore$/.test(f.path)).map((f) => ({ path: `${prefix}/${f.path}`, content: f.content }));
  const ignored = ignoreMatcher([...above, ...inside], ".gitignore");
  return new Set(files.filter((f) => ignored(`${prefix}/${f.path}`)).map((f) => f.path));
}

async function loadTarget(options: CliOptions, io: Io, lang: Lang): Promise<Target | string> {
  if (options.demo) {
    return {
      files: sampleProject(),
      gitTracked: null,
      gitIgnored: null,
      uriPrefix: "",
      projectName: `${SAMPLE_NAME} (demo)`,
      truncated: false,
      unread: [],
    };
  }
  const input = options.path ?? ".";
  const target = resolve(io.cwd, input);
  let stat;
  try {
    stat = statSync(target);
  } catch {
    return say(M.notFound, lang, { path: input });
  }
  if (stat.isFile()) {
    // A single file: the project around it is not scanned, but git still says whether
    // the file is committed or ignored (by the .gitignore in a parent folder, say).
    const name = basename(target);
    const git = await gitFileInfo(target, gitOptions(io));
    const base = {
      gitTracked: git?.tracked ?? null,
      // Without git, the scan would only see the file itself, not the .gitignore next to it.
      gitIgnored: git ? git.ignored : gitignoreCovers(target, io.cwd) ? new Set([name]) : null,
      uriPrefix: git?.prefix ?? "",
      projectName: name,
      truncated: false,
    };
    if (stat.size > MAX_FILE_BYTES) return { ...base, files: [], unread: [{ path: name, reason: "too-large" }] };
    let content: string;
    try {
      content = readFileSync(target, "utf8");
    } catch (error) {
      return say(M.cantRead, lang, { path: input, reason: (error as Error).message });
    }
    return { ...base, files: looksBinary(content) ? [] : [{ path: name, content }], unread: [] };
  }
  if (!stat.isDirectory()) return say(M.notFound, lang, { path: input });
  let walked;
  try {
    walked = walk(target);
  } catch (error) {
    // The folder itself can't be read (no permission, macOS privacy protection): nothing was checked.
    return say(M.cantRead, lang, { path: input, reason: (error as Error).message });
  }
  const git = await gitInfo(target, gitOptions(io));
  return {
    files: walked.files,
    gitTracked: git?.tracked ?? null,
    gitIgnored: git ? git.ignored : gitignoredInFolder(target, io.cwd, walked.files),
    uriPrefix: git?.prefix ?? "",
    projectName: basename(target) || target,
    truncated: walked.truncated,
    unread: walked.unread,
  };
}

/** A path as one shell word: quoted when needed, and never mistaken for an option. */
function shellWord(path: string): string {
  const safe = path.startsWith("-") ? `./${path}` : path;
  return /^[\w./@:+-]+$/.test(safe) ? safe : `"${safe.replace(/(["\\$`])/g, "\\$1")}"`;
}

/**
 * How to run the same scan again, for the hints in the text report. Always through npx,
 * as the README shows: a plain `shipbelt` is only on PATH after a global install. The
 * language is kept, or a Polish report could come back in English.
 */
function rerunCommand(options: CliOptions): string {
  const parts = ["npx shipbelt"];
  if (options.demo) parts.push("--demo");
  else if (options.path && options.path !== ".") parts.push(shellWord(options.path));
  if (options.lang) parts.push("--lang", options.lang);
  if (options.rules) parts.push("--rules", options.rules.join(","));
  return parts.join(" ");
}

class LinkError extends Error {}

/**
 * Write a report without following a symbolic link at `path`. A scanned project could
 * ship `shipbelt-report.html` as a link to ~/.bashrc, and the documented command would
 * then replace that file with the report.
 */
function writeReport(path: string, content: string): void {
  mkdirSync(dirname(path), { recursive: true });
  let existing;
  try {
    existing = lstatSync(path);
  } catch {
    existing = undefined;
  }
  if (existing?.isSymbolicLink()) throw new LinkError();
  // O_NOFOLLOW also catches a link created after the check (POSIX only; Windows has no such flag).
  let fd: number;
  try {
    fd = openSync(path, constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | (constants.O_NOFOLLOW ?? 0), 0o644);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ELOOP") throw new LinkError();
    throw error;
  }
  try {
    writeFileSync(fd, content);
  } finally {
    closeSync(fd);
  }
}

function render(result: ScanResult, options: CliOptions, lang: Lang, target: Target, color: boolean, width: number | undefined): string {
  const { projectName, unread, truncated } = target;
  switch (options.format) {
    case "markdown":
      return renderMarkdown(result, { lang, projectName, unread, truncated });
    case "html":
      return renderHtml(result, { lang, projectName, unread, truncated });
    case "json":
      return renderJson(result, { lang, unread, truncated });
    case "sarif":
      return renderSarif(result, { lang, uriPrefix: target.uriPrefix, unread, truncated });
    default:
      return renderText(result, { lang, color, projectName, unread, truncated, command: rerunCommand(options), ...(width ? { width } : {}) });
  }
}

/** Words of `text` in lines of at most `width` characters, each starting with `indent`. */
function wrapText(text: string, width: number, indent: string): string[] {
  const lines: string[] = [];
  let line = "";
  for (const word of text.split(/\s+/).filter(Boolean)) {
    if (line && indent.length + line.length + 1 + word.length > width) {
      lines.push(indent + line);
      line = word;
    } else line = line ? `${line} ${word}` : word;
  }
  if (line) lines.push(indent + line);
  return lines;
}

/**
 * Run the command line. Returns the exit code: 0 nothing at or above --fail-on,
 * 1 problems found, 2 the check could not run (bad option, missing or unreadable folder,
 * unwritable --out or an internal error). Files that couldn't be read don't change the exit code:
 * the reports name them, and a big bundle shouldn't fail every build.
 */
export async function main(argv: string[], io: Io = processIo()): Promise<number> {
  const { options, errors } = parseArgs(argv);
  const lang: Lang = options.lang ?? langFromEnv(io.env, io.locale);
  try {
    if (errors.length) {
      for (const error of errors) io.stderr(`shipbelt: ${error.message[lang]}\n`);
      io.stderr(say(M.seeHelp, lang) + "\n");
      return 2;
    }
    if (options.help) {
      io.stdout(helpText(lang));
      return 0;
    }
    if (options.version) {
      io.stdout(`${VERSION}\n`);
      return 0;
    }
    if (options.listRules) {
      // No severity column: most checks report critical or warning depending on where the
      // problem is, so one label per check would be wrong. Each description says which case is which.
      if (options.format === "json") {
        const list = RULES.map((rule) => ({ id: rule.id, ...ruleSummary(rule, lang) }));
        io.stdout(JSON.stringify(list, null, 2) + "\n");
      } else {
        const idWidth = Math.max(...RULES.map((rule) => rule.id.length));
        const lineWidth = Math.max(60, Math.min(100, io.columns ?? 80));
        const indent = " ".repeat(idWidth + 2);
        const blocks = RULES.map((rule) => {
          const { title, description } = ruleSummary(rule, lang);
          return [`${rule.id.padEnd(idWidth)}  ${title}`, ...wrapText(description, lineWidth, indent)].join("\n");
        });
        io.stdout(blocks.join("\n\n") + "\n");
      }
      return 0;
    }
    if (options.writeSample) return writeSample(options.writeSample, sampleProject(), io, lang);
    if (options.writeCleanSample) return writeSample(options.writeCleanSample, cleanSampleProject(), io, lang);

    if (options.rules) {
      const known = new Set(RULES.map((rule) => rule.id));
      const unknown = options.rules.filter((id) => !known.has(id));
      if (unknown.length) {
        io.stderr(`shipbelt: ${say(M.unknownRules, lang, { ids: unknown.join(", "), all: [...known].join(", ") })}\n`);
        return 2;
      }
    }

    const target = await loadTarget(options, io, lang);
    if (typeof target === "string") {
      io.stderr(`shipbelt: ${target}\n`);
      return 2;
    }
    if (options.demo) io.stderr(say(M.demo, lang, { name: SAMPLE_NAME }));
    if (target.truncated) io.stderr(say(M.truncated, lang, { max: "20000" }) + "\n");

    const result = scan(target.files, {
      gitTracked: target.gitTracked,
      gitIgnored: target.gitIgnored,
      ...(options.rules ? { rules: options.rules } : {}),
    });
    const color = options.color && !io.env.NO_COLOR && (io.isTTY || Boolean(io.env.FORCE_COLOR && io.env.FORCE_COLOR !== "0"));

    if (options.out) {
      const outPath = resolve(io.cwd, options.out);
      try {
        writeReport(outPath, render(result, options, lang, target, false, undefined));
      } catch (error) {
        const message = error instanceof LinkError ? say(M.outIsLink, lang, { path: options.out }) : say(M.cantWrite, lang, { path: options.out, reason: (error as Error).message });
        io.stderr(`shipbelt: ${message}\n`);
        return 2;
      }
      io.stdout(summaryLine(result, { lang, color, unread: target.unread, truncated: target.truncated }) + "\n");
      if (!options.quiet) io.stdout(say(M.saved, lang, { path: displayPath(outPath, io.cwd) }) + "\n");
    } else if (options.quiet) {
      // Whatever the format: --quiet prints only the summary line.
      io.stdout(summaryLine(result, { lang, color, unread: target.unread, truncated: target.truncated }) + "\n");
    } else {
      io.stdout(render(result, options, lang, target, color, io.columns));
    }

    const failOn = options.failOn ?? (options.demo ? "none" : "critical");
    return failOn !== "none" && hasFindingsAtLeast(result, failOn) ? 1 : 0;
  } catch (error) {
    io.stderr(say(M.crashed, lang, { reason: error instanceof Error ? error.message : String(error) }) + "\n");
    return 2;
  }
}
