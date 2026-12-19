import type { Lang, LocalizedText } from "@shipbelt/core";

export const FORMATS = ["text", "markdown", "html", "json", "sarif"] as const;
export type Format = (typeof FORMATS)[number];
export const FAIL_ON = ["critical", "warning", "none"] as const;
export type FailOn = (typeof FAIL_ON)[number];

export interface CliOptions {
  path: string | undefined;
  lang: Lang | undefined;
  format: Format;
  out: string | undefined;
  /** `undefined` when not given (the default depends on --demo). */
  failOn: FailOn | undefined;
  rules: string[] | undefined;
  demo: boolean;
  color: boolean;
  quiet: boolean;
  version: boolean;
  help: boolean;
  listRules: boolean;
  /** Hidden: write the sample project (or its clean twin) to a folder, for CI and dogfooding. */
  writeSample: string | undefined;
  writeCleanSample: string | undefined;
}

export interface UsageError {
  message: LocalizedText;
}

export interface ParsedArgs {
  options: CliOptions;
  errors: UsageError[];
}

const VALUE_FLAGS = new Set(["--lang", "--format", "--out", "--fail-on", "--rules", "--write-sample", "--write-clean-sample"]);
const BOOLEAN_FLAGS = new Set(["--demo", "--no-color", "--quiet", "--version", "--help", "--list-rules"]);
const ALIASES: Record<string, string> = { "-h": "--help", "-q": "--quiet", "-o": "--out", "-f": "--format" };

function oneOf<T extends string>(value: string, allowed: readonly T[]): value is T {
  return (allowed as readonly string[]).includes(value);
}

/** Parse command-line arguments. Never throws: problems are returned as `errors`. */
export function parseArgs(argv: string[]): ParsedArgs {
  const options: CliOptions = {
    path: undefined,
    lang: undefined,
    format: "text",
    out: undefined,
    failOn: undefined,
    rules: undefined,
    demo: false,
    color: true,
    quiet: false,
    version: false,
    help: false,
    listRules: false,
    writeSample: undefined,
    writeCleanSample: undefined,
  };
  const errors: UsageError[] = [];
  const err = (en: string, pl: string) => errors.push({ message: { en, pl } });
  const positional: string[] = [];

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--") {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (!arg.startsWith("-") || arg === "-") {
      positional.push(arg);
      continue;
    }
    const eq = arg.startsWith("--") ? arg.indexOf("=") : -1;
    const name = ALIASES[eq === -1 ? arg : arg.slice(0, eq)] ?? (eq === -1 ? arg : arg.slice(0, eq));
    let value: string | undefined = eq === -1 ? undefined : arg.slice(eq + 1);

    if (BOOLEAN_FLAGS.has(name)) {
      if (value !== undefined) {
        err(`${name} doesn't take a value.`, `${name} nie przyjmuje wartości.`);
        continue;
      }
      if (name === "--demo") options.demo = true;
      else if (name === "--no-color") options.color = false;
      else if (name === "--quiet") options.quiet = true;
      else if (name === "--version") options.version = true;
      else if (name === "--help") options.help = true;
      else if (name === "--list-rules") options.listRules = true;
      continue;
    }
    if (!VALUE_FLAGS.has(name)) {
      err(`Unknown option: ${arg}`, `Nieznana opcja: ${arg}`);
      continue;
    }
    if (value === undefined) {
      const next = argv[i + 1];
      if (next === undefined || (next.startsWith("-") && next !== "-")) {
        err(`${name} needs a value.`, `${name} wymaga wartości.`);
        continue;
      }
      value = next;
      i++;
    }
    switch (name) {
      case "--lang":
        if (oneOf(value, ["en", "pl"] as const)) options.lang = value;
        else err(`--lang must be "en" or "pl", not "${value}".`, `--lang musi mieć wartość "en" albo "pl", a nie "${value}".`);
        break;
      case "--format":
        if (oneOf(value, FORMATS)) options.format = value;
        else err(`--format must be one of: ${FORMATS.join(", ")} (got "${value}").`, `--format musi być jednym z: ${FORMATS.join(", ")} (podano "${value}").`);
        break;
      case "--fail-on":
        if (oneOf(value, FAIL_ON)) options.failOn = value;
        else err(`--fail-on must be one of: ${FAIL_ON.join(", ")} (got "${value}").`, `--fail-on musi być jednym z: ${FAIL_ON.join(", ")} (podano "${value}").`);
        break;
      case "--out":
        if (value.trim() === "") err("--out needs a file name.", "--out wymaga nazwy pliku.");
        else options.out = value;
        break;
      case "--rules": {
        const ids = value.split(",").map((id) => id.trim()).filter(Boolean);
        if (!ids.length) err("--rules needs at least one check id.", "--rules wymaga co najmniej jednego identyfikatora sprawdzenia.");
        else options.rules = ids;
        break;
      }
      case "--write-sample":
        options.writeSample = value;
        break;
      case "--write-clean-sample":
        options.writeCleanSample = value;
        break;
    }
  }

  if (positional.length > 1) {
    err(
      `Only one folder can be scanned at a time (got: ${positional.join(", ")}).`,
      `Można sprawdzić tylko jeden folder naraz (podano: ${positional.join(", ")}).`,
    );
  }
  options.path = positional[0];
  if (options.demo && options.path !== undefined) {
    err("--demo scans the built-in sample app, so it can't be combined with a folder.", "--demo sprawdza wbudowaną przykładową aplikację, więc nie można go łączyć z folderem.");
  }
  return { options, errors };
}

/**
 * Report language from the environment: Polish when the locale says so, otherwise English.
 * The locale variables come first (so `LANG=C` still means English); without any, as in
 * cmd and PowerShell on Windows, the system's own locale decides (`systemLocale`, e.g.
 * "pl-PL" from `Intl`).
 */
export function langFromEnv(env: Record<string, string | undefined>, systemLocale = ""): Lang {
  const locale = env.LC_ALL || env.LC_MESSAGES || env.LANG || systemLocale;
  return /^pl/i.test(locale) ? "pl" : "en";
}

/** The operating system's locale as the JavaScript runtime sees it (e.g. "pl-PL"), or "" when unknown. */
export function systemLocale(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().locale ?? "";
  } catch {
    return "";
  }
}
