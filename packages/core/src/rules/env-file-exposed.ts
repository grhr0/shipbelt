import { isEnvTemplate } from "../classify.js";
import { looksSecretName, parseEnv, publicPrefixOf, type EnvEntry } from "../env.js";
import { entropy, findProviderSecrets, findSupabaseKeys, findSupabaseSecrets, isPlaceholder, maskSecret } from "../secrets.js";
import type { Finding, Rule, ScanContext, ScannedFile } from "../types.js";

/**
 * Words in a variable name that suggest a credential, at the end of a word, so that
 * KEYCLOAK_REALM, TOKENIZERS_PARALLELISM, BYPASS_CACHE or PASSWORDLESS_LOGIN don't count
 * (APIKEY and SECRETKEY still do).
 */
const SECRET_WORD = /(?:KEYS?|TOKENS?|SECRETS?|PASSWORDS?|PASSWD|PASSPHRASE|CREDENTIALS?|CREDS)(?:_|$)|(?:^|_)(?:PASS|PWD)(?:_|$)|(?:^|_)PRIVATE$/;

/**
 * Values that say they aren't real: Django's `django-insecure-…`, `change-me`, `dev-…`, and the
 * JWT secret every local Supabase stack shares (`super-secret-jwt-token-with-at-least-32-characters-long`).
 */
const NOT_REAL = /insecure|change[-_.]?me|not[-_.]?(?:a[-_.]?)?(?:real[-_.]?)?secret|super-secret-jwt-token|^(?:dev|development|test|testing|local|dummy|demo)[-_.]/i;
/**
 * Passwords from the official Docker image docs (postgres: `mysecretpassword`, mysql and
 * mariadb: `my-secret-pw`). Everyone knows them, so they are fine on a laptop and a real
 * risk on a server: reported softly, and only when the file is committed.
 */
const WELL_KNOWN_PASSWORD = /^(?:mysecretpassword|my-secret-pw)$/i;

function placeholderish(value: string): boolean {
  return isPlaceholder(value) || NOT_REAL.test(value);
}

/**
 * Names whose values are public by design or are not the secret itself (an id, a path,
 * a URL, a setting about a key). Only used for the name-based guess: a value with a
 * recognisable secret format is reported whatever its name.
 */
const NOT_SECRET_NAME = new RegExp(
  [
    "PUBLIC",
    "PUBLISHABLE",
    "ANON_KEY",
    "_PK$",
    "SITE_KEY",
    "MEASUREMENT_ID",
    "SEARCH_(?:ONLY_)?(?:API_)?KEY",
    "VAPID_KEY",
    "KEYWORD",
    "KEYBOARD",
    "MONKEY",
    "(?:^|_)(?:IDS?|NAMES?|PATHS?|FILES?|DIR|DIRECTORY|URLS?|URIS?|HOSTS?|HOSTNAME|ENDPOINT|DOMAIN|PORT|REGION|ALG|ALGORITHM|EXPIRES?|EXPIRES_IN|EXPIRY|EXPIRATION|TTL|LIFETIME|MAX_AGE|LENGTH|SIZE|COUNT|LIMIT|ENABLED|DISABLED|TYPE|VERSION|HEADER|FORMAT|PREFIX|FIELD|COLUMN|ISSUER|AUDIENCE|SCOPES?|MODE|HINT)$",
  ].join("|"),
);

/** Encrypted values (dotenvx, sops) are meant to be committed. */
const ENCRYPTED = /^(?:encrypted:|ENC\[)/;
/** Keys that are public by design: Stripe/Clerk/Mapbox `pk_`/`pk.`, Supabase publishable, PostHog project keys. */
const PUBLIC_VALUE = /^(?:pk[_.]|sb_publishable_|phc_)/;
/** `${OTHER}` or `$OTHER`: a reference to another variable, not a value. */
const REFERENCE = /\$\{|^\$[A-Za-z_]/;
const NUMBER = /^[-+]?\d+(?:\.\d+)?$/;
const PATH_LIKE = /^(?:\.{1,2}[\\/]|~\/|[A-Za-z]:[\\/]|\/(?:[\w.-]+\/)+[\w.-]+$)|^[\w./\\-]+\.(?:json|pem|key|crt|cer|p12|pfx|jks|txt|ya?ml)$/i;
/** A URI with a scheme (`postgres://…`, `file:./dev.db`, `op://vault/item`). Credentials decide, not the name. */
const URI_WITH_AUTHORITY = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)/i;
const URI_NO_AUTHORITY = /^(?:file|sqlite3?|memory|mem):/i;
/** Keyword connection strings: `Server=…;User Id=…;Password=…` or `host=… password=…`. */
const KEYWORD_CONN = /(?:^|[;\s])(?:server|host|data source|database|dbname|user id|uid|user)\s*=/i;
const KEYWORD_PASSWORD = /(?:^|[;\s])(?:password|pwd)\s*=\s*([^;\s]+)/i;
const KEYWORD_LOCAL = /(?:server|host|data source)\s*=\s*(?:tcp:)?(?:localhost|127\.0\.0\.1|\(localdb\)|\.)(?:[;,:\s\\]|$)/i;
/** Hosts that only make sense on the developer's machine or inside a private network, or that can't exist (example.com). */
const LOCAL_HOST =
  /^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[[0-9a-f:]*\]|host\.docker\.internal|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|[^.]*|(?:.+\.)?example\.(?:com|net|org)|.+\.(?:example|invalid|test|localhost))$/i;
const PEM_HEADER = /-----BEGIN [A-Z ]*PRIVATE KEY-----/;
/** Google API keys in non-Gemini variables are browser keys (Firebase, Maps): public by design. */
const GOOGLE_BROWSER_KEY = /^AIza[0-9A-Za-z_-]{35}$/;

/** `.env.test` is meant to be committed with test defaults (Next.js docs); only real key formats count there. */
const TEST_ENV = /^\.env\.(?:test|testing|e2e|ci)$|^(?:test|testing|e2e|ci)\.env$/;
/** Test data folders: their .env files hold made-up values. */
const FIXTURE_DIR = /(^|\/)(?:__fixtures__|fixtures?|testdata|test-data|__mocks__)\//i;

/** The ports of the local Supabase stack (API 54321, database 54322 …). */
const LOCAL_SUPABASE_PORT = /^5432\d$/;

const MASK = "••••••••";

/** How far a file's entries are trusted. */
interface Trust {
  /** Report names that only sound secret (`SESSION_SECRET=…`) when the value looks random. */
  nameGuess: boolean;
  /** Passwords in connection strings: all real-looking ones, only long random ones, or none. */
  passwords: "any" | "strong" | "none";
}

/** What `detect` found in one entry. */
interface Hit {
  /** The value with its secret part masked, for the excerpt. */
  masked: string;
  /** A password from the Docker docs that everyone knows (see WELL_KNOWN_PASSWORD). */
  wellKnown?: boolean;
}

interface Detection {
  name: string;
  /** Offset of the variable name in the file. */
  nameIndex: number;
  /** Offset and length of the value in the file. */
  valueIndex: number;
  value: string;
  /** The value with its secret part masked, for the excerpt. */
  masked: string;
  wellKnown: boolean;
}

function maskProviderValues(value: string, secrets: string[]): string {
  let out = value;
  for (const s of secrets) out = out.split(s).join(maskSecret(s));
  return out;
}

/** A password in an example file counts only when it is long and random: short ones are usually made up for the docs. */
function strong(password: string): boolean {
  return password.length >= 16 && entropy(password) >= 3.5;
}

/** The password of a URL with credentials (`scheme://user:password@host`), when it is a real one for a remote host. */
function urlPassword(value: string, onlyStrong: boolean): { masked: string } | null {
  const m = URI_WITH_AUTHORITY.exec(value);
  if (!m) return null;
  const authority = m[2]!;
  const at = authority.lastIndexOf("@");
  if (at === -1) return null;
  const userinfo = authority.slice(0, at);
  const colon = userinfo.indexOf(":");
  if (colon === -1) return null;
  const password = userinfo.slice(colon + 1);
  const host = authority.slice(at + 1).replace(/:\d*$/, "");
  if (!password || REFERENCE.test(password) || placeholderish(password) || LOCAL_HOST.test(host)) return null;
  if (onlyStrong && !strong(password)) return null;
  const start = m[1]!.length + 3 + colon + 1;
  return { masked: value.slice(0, start) + "****" + value.slice(start + password.length) };
}

/** The password of a keyword connection string, when it is a real one for a remote server. */
function keywordPassword(value: string, onlyStrong: boolean): { masked: string } | null {
  if (!KEYWORD_CONN.test(value)) return null;
  const m = KEYWORD_PASSWORD.exec(value);
  if (!m) return null;
  const password = m[1]!;
  if (REFERENCE.test(password) || placeholderish(password) || KEYWORD_LOCAL.test(value)) return null;
  if (onlyStrong && !strong(password)) return null;
  const start = (m.index ?? 0) + m[0].length - password.length;
  return { masked: value.slice(0, start) + "****" + value.slice(start + password.length) };
}

/**
 * Whether one entry holds a secret, and how to mask it. Value formats decide first
 * (provider keys, Supabase secret keys, private keys, passwords in connection strings);
 * the variable name is only a fallback guess, used when `trust.nameGuess` is true.
 */
function detect(entry: EnvEntry, content: string, trust: Trust): Hit | null {
  const { name, value } = entry;
  if (!value || publicPrefixOf(name) || ENCRYPTED.test(value)) return null;

  // Provider formats. The name gives Gemini keys their context, and nothing else on the
  // line does, so a Firebase key next to a Gemini key isn't mistaken for one.
  const line = `${name}=${value}`;
  const provider = findProviderSecrets(line)
    .filter((s) => s.index > name.length)
    .map((s) => s.value);
  // The demo JWTs of local Supabase (`"iss": "supabase-demo"`) come back as public: they only work locally.
  const supabase = findSupabaseKeys(value);
  const supabaseSecret = supabase.filter((s) => s.type === "secret").map((s) => s.value);
  if (provider.length || supabaseSecret.length) return { masked: maskProviderValues(value, [...provider, ...supabaseSecret]) };

  // A private key whose value continues on the next lines (a quoted multi-line PEM).
  if (PEM_HEADER.test(value)) {
    const keys = findProviderSecrets(content.slice(entry.index, entry.index + 16384)).filter(
      (s) => s.provider === "private-key" && s.index < value.length,
    );
    if (keys.length) return { masked: maskSecret(keys[0]!.value) };
  }

  if (trust.passwords !== "none") {
    const onlyStrong = trust.passwords === "strong";
    const url = urlPassword(value, onlyStrong) ?? keywordPassword(value, onlyStrong);
    if (url) return url;
  }
  if (!trust.nameGuess) return null;

  // From here on, only the name suggests a secret: stay quiet whenever the value looks like anything else.
  if (URI_WITH_AUTHORITY.test(value) || URI_NO_AUTHORITY.test(value) || KEYWORD_CONN.test(value)) return null;
  if (supabase.length || PUBLIC_VALUE.test(value)) return null;
  if (GOOGLE_BROWSER_KEY.test(value)) return null;
  if (REFERENCE.test(value) || NUMBER.test(value) || PATH_LIKE.test(value) || /\s/.test(value)) return null;
  if (value.length < 8 || placeholderish(value)) return null;
  const upper = name.toUpperCase();
  if (NOT_SECRET_NAME.test(upper)) return null;
  // On its own looksSecretName() only adds SERVICE_ROLE names here: everything else it knows is
  // covered by SECRET_WORD or decided by the value.
  if (SECRET_WORD.test(upper) || (looksSecretName(name) && upper.includes("SERVICE_ROLE"))) {
    return WELL_KNOWN_PASSWORD.test(value) ? { masked: MASK, wellKnown: true } : { masked: MASK };
  }
  return null;
}

/** Entries of commented-out lines (`# OLD_KEY=…`), with offsets in the whole file. */
function commentedEntries(content: string): EnvEntry[] {
  const out: EnvEntry[] = [];
  let offset = 0;
  for (const line of content.split("\n")) {
    const m = /^([ \t]*#+[ \t]*)(?=(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_.-]*[ \t]*=)/.exec(line);
    if (m) {
      for (const e of parseEnv(line.slice(m[1]!.length))) {
        out.push({ ...e, index: e.index + offset + m[1]!.length, nameIndex: e.nameIndex + offset + m[1]!.length });
      }
    }
    offset += line.length + 1;
  }
  return out;
}

function lineBounds(content: string, index: number): { start: number; end: number } {
  const start = content.lastIndexOf("\n", index - 1) + 1;
  const end = content.indexOf("\n", index);
  return { start, end: end === -1 ? content.length : end };
}

/** Same convention as the scanner: `shipbelt-ignore` on the line, or `shipbelt-ignore-next-line` above it. */
function silenced(content: string, index: number): boolean {
  const { start, end } = lineBounds(content, index);
  if (/shipbelt-ignore/.test(content.slice(start, end))) return true;
  if (start === 0) return false;
  const above = lineBounds(content, start - 1);
  return /shipbelt-ignore-next-line/.test(content.slice(above.start, above.end));
}

/**
 * Output of `supabase status -o env` and similar files: they point at the local Supabase stack
 * (a local host on port 5432x) and nowhere else, so their secrets are the defaults every
 * local stack shares (JWT secret, S3 keys) and only key formats count.
 */
function localSupabaseStack(entries: EnvEntry[]): boolean {
  let local = false;
  for (const { value } of entries) {
    const m = URI_WITH_AUTHORITY.exec(value);
    if (!m) continue;
    const hostPort = m[2]!.slice(m[2]!.lastIndexOf("@") + 1);
    if (!LOCAL_HOST.test(hostPort.replace(/:\d*$/, ""))) return false;
    if (LOCAL_SUPABASE_PORT.test(/:(\d+)$/.exec(hostPort)?.[1] ?? "")) local = true;
  }
  return local;
}

/** All secret-looking entries of an env file, in file order. */
function secretEntries(file: ScannedFile, trust: Trust): Detection[] {
  const entries = parseEnv(file.content);
  const nameGuess = trust.nameGuess && !TEST_ENV.test(file.name) && !localSupabaseStack(entries);
  const out: Detection[] = [];
  for (const [list, guess] of [
    [entries, nameGuess],
    // Commented-out lines count only with a recognisable secret format: they are often documentation.
    [commentedEntries(file.content), false],
  ] as const) {
    for (const entry of list) {
      const hit = detect(entry, file.content, { ...trust, nameGuess: guess });
      if (hit === null || silenced(file.content, entry.nameIndex)) continue;
      out.push({ name: entry.name, nameIndex: entry.nameIndex, valueIndex: entry.index, value: entry.value, masked: hit.masked, wellKnown: hit.wellKnown ?? false });
    }
  }
  return out.sort((a, b) => a.nameIndex - b.nameIndex);
}

/** The excerpt of the entry's line, built from a copy of the file where its value (and any other key on the line) is masked. */
function maskedExcerpt(ctx: ScanContext, file: ScannedFile, d: Detection, init: Omit<Finding, "file" | "line" | "column" | "excerpt">): string {
  const content = file.content;
  const { start, end } = lineBounds(content, d.nameIndex);
  let line = content.slice(start, d.valueIndex) + d.masked + content.slice(d.valueIndex + d.value.length, end);
  for (const s of [...findProviderSecrets(line), ...findSupabaseSecrets(line)]) line = line.split(s.value).join(maskSecret(s.value));
  const copy = { ...file, content: content.slice(0, start) + line + content.slice(end) };
  return ctx.findingAt(copy, d.nameIndex, { ...init, length: d.name.length }).excerpt;
}

const GIT_NOTE_UNTRACKED = {
  en: "Git isn't tracking it right now, but a single `git add .` (which AI tools and editors can run for you) would add it to your repository.",
  pl: "Git go teraz nie śledzi, ale wystarczy jedno `git add .` (które narzędzia AI i edytory mogą wykonać za Ciebie), żeby trafił do repozytorium.",
};

const TEMPLATE_NOTE_TRACKED = {
  en: "It is committed to your git repository, so the values are in its history.",
  pl: "Jest w Twoim repozytorium git, więc te wartości są w jego historii.",
};

const TEMPLATE_NOTE_UNTRACKED = {
  en: "Git isn't tracking it right now, but example files are meant to be committed, so it will probably end up in your repository.",
  pl: "Git go teraz nie śledzi, ale pliki przykładowe zwykle trafiają do repozytorium, więc ten pewnie też tam trafi.",
};

/**
 * The .gitignore lines that keep this file out of git, for the texts. `.env.*` covers every
 * dotenv name; a file named like `config/production.env` needs its own line.
 */
function ignoreVars(file: ScannedFile): Record<string, string> {
  if (file.name.startsWith(".env")) {
    return {
      ignoreStep:
        "Add these three lines to the .gitignore file in the main folder of your project: .env, .env.* and !.env.example. The last one keeps a template without real values in the repository.",
      ignoreStepPl:
        "Dopisz te trzy linie do pliku .gitignore w głównym folderze projektu: .env, .env.* i !.env.example. Ostatnia zostawia w repozytorium szablon bez prawdziwych wartości.",
      ignoreLines: ".env, .env.* and !.env.example",
      ignoreLinesPl: ".env, .env.* i !.env.example",
      ignoreBuilder: "Make .gitignore ignore .env and .env.*, but keep .env.example.",
      ignoreBuilderPl: "Ustaw .gitignore tak, żeby ignorował .env i .env.*, ale zostawiał .env.example.",
    };
  }
  return {
    ignoreStep: `Add the line ${file.path} to the .gitignore file in the main folder of your project.`,
    ignoreStepPl: `Dopisz linię ${file.path} do pliku .gitignore w głównym folderze projektu.`,
    ignoreLines: file.path,
    ignoreLinesPl: file.path,
    ignoreBuilder: "Make .gitignore ignore the env file that holds these secrets (and any other env file with real values), but keep example files with empty values.",
    ignoreBuilderPl:
      "Ustaw .gitignore tak, żeby ignorował plik env z tymi sekretami (i każdy inny plik env z prawdziwymi wartościami), ale zostawiał pliki przykładowe z pustymi wartościami.",
  };
}

function gitNoteUnknown(path: string) {
  return {
    en: `shipbelt couldn't check git here, so the file may already be committed. To find out, run \`git log --all -- ${path}\` in the project folder: if it prints anything, the file is in your repository's history.`,
    pl: `shipbelt nie miał tu dostępu do informacji z git, więc plik może już być w repozytorium. Żeby to sprawdzić, uruchom w folderze projektu \`git log --all -- ${path}\`: jeśli coś się wypisze, plik jest w historii repozytorium.`,
  };
}

/** Which variant a file gets, how far its entries are trusted, and its git note. */
interface Verdict {
  variant: string;
  severity: "critical" | "warning";
  trust: Trust;
  note?: { en: string; pl: string };
}

function verdictFor(ctx: ScanContext, file: ScannedFile): Verdict | null {
  const tracked = ctx.gitTracked?.has(file.path) ?? false;
  const known = ctx.gitTracked !== null;
  // Files ignored only by .git/info/exclude or a global excludes file count as ignored too:
  // the CLI's answer from git doesn't say which rule matched.
  const ignored = !tracked && ctx.isGitIgnored(file.path);
  if (isEnvTemplate(file.path)) {
    // Example files are meant to be shared: names alone mean nothing there, only real key formats do.
    if (ignored) return null;
    const note = tracked ? TEMPLATE_NOTE_TRACKED : known ? TEMPLATE_NOTE_UNTRACKED : gitNoteUnknown(file.path);
    return { variant: "template", severity: tracked ? "critical" : "warning", trust: { nameGuess: false, passwords: "strong" }, note };
  }
  if (ignored) {
    // Ignored now, but without git information it may have been committed earlier (a GitHub
    // "Download ZIP" holds only committed files). Only real key formats are worth that warning.
    return known ? null : { variant: "ignored-unknown", severity: "warning", trust: { nameGuess: false, passwords: "none" } };
  }
  if (tracked) return { variant: "tracked", severity: "critical", trust: { nameGuess: true, passwords: "any" } };
  const note = known ? GIT_NOTE_UNTRACKED : gitNoteUnknown(file.path);
  return { variant: "not-ignored", severity: "warning", trust: { nameGuess: true, passwords: "any" }, note };
}

/** The file's finding, at its first reported entry, or null. */
function fileFinding(ctx: ScanContext, file: ScannedFile): Finding | null {
  const verdict = verdictFor(ctx, file);
  if (!verdict) return null;
  const entries = secretEntries(file, verdict.trust);
  let reported = entries.filter((e) => !e.wellKnown);
  let { variant, severity } = verdict;
  // Only the Docker docs' passwords: harmless on a laptop, so said softly, and only once committed.
  if (reported.length === 0 && entries.length > 0 && variant === "tracked") {
    reported = entries;
    variant = "default-password";
    severity = "warning";
  }
  const first = reported[0];
  if (!first) return null;

  // Values never go into vars: only variable names.
  const names = [...new Set(reported.map((e) => e.name))];
  const vars: Record<string, string> = {
    count: String(names.length),
    names: names.slice(0, 3).join(", "),
    more: names.length > 3 ? ", …" : "",
    ...ignoreVars(file),
  };
  if (verdict.note) {
    vars.gitNote = verdict.note.en;
    vars.gitNotePl = verdict.note.pl;
  }
  const init = { ruleId: "env-file-exposed", severity, variant, vars };
  const finding = ctx.findingAt(file, first.nameIndex, { ...init, length: first.name.length });
  finding.excerpt = maskedExcerpt(ctx, file, first, init);
  return finding;
}

/**
 * An environment file with secret values that is committed to git (`tracked`, critical), or
 * that no .gitignore rule keeps out of it (`not-ignored`, warning). Also, with hedged
 * wording: example files (`.env.example` …) holding values in real key formats
 * (`template`), ignored files with real key formats when shipbelt has no git information
 * (`ignored-unknown`), and committed files whose only passwords are the Docker docs'
 * defaults (`default-password`). Files with only public-prefixed values (VITE_,
 * NEXT_PUBLIC_ …) are never reported. One finding per file, at its first secret-looking entry.
 */
export const envFileExposed: Rule = {
  id: "env-file-exposed",
  severity: "critical",
  summary: {
    title: {
      en: ".env file with secrets that is or could be committed to git",
      pl: "Plik .env z sekretami, który trafił lub może trafić do repozytorium",
    },
    description: {
      en: "Finds .env files with secrets that are committed to git or not covered by .gitignore, example files such as .env.example that hold real keys, and committed env files that set a well-known default password. Without git information (for example in a folder opened in the web app), it asks you to check that the file was never committed.",
      pl: "Wyszukuje pliki .env z sekretami, które są w repozytorium git albo nie są objęte .gitignore, pliki przykładowe, np. .env.example, z prawdziwymi kluczami i pliki env w repozytorium, które ustawiają powszechnie znane domyślne hasło. Bez informacji z git (np. w folderze otwartym w aplikacji webowej) prosi o sprawdzenie, czy plik nigdy nie trafił do repozytorium.",
    },
  },
  text: {
    title: {
      en: ".env file with secrets is committed to git",
      pl: "Plik .env z sekretami jest w repozytorium git",
    },
    what: {
      en: "{file} is committed to your git repository, and it holds values that look like secrets: {names}{more} ({count} in total). A committed file stays in the repository's history: deleting it or adding it to .gitignore later doesn't remove the copies that are already there.",
      pl: "Plik {file} jest w Twoim repozytorium git i zawiera wartości, które wyglądają na sekrety: {names}{more} (łącznie: {count}). Plik dodany do repozytorium zostaje w jego historii: późniejsze usunięcie go albo dopisanie do .gitignore nie kasuje kopii, które już tam są.",
    },
    impact: {
      en: "Everyone who can read the repository, now or later, can read these keys and passwords: collaborators, contractors, tools and services connected to it, and the whole internet if the repository is or ever becomes public. Leaks like this are common and keys often keep working for years: GitGuardian counted 28.65 million new secrets in public GitHub commits in 2025 (34% more than in 2024), and of the leaked secrets it confirmed as valid in 2022, more than 64% still worked in January 2026.",
      pl: "Te klucze i hasła może odczytać każdy, kto ma lub będzie miał dostęp do repozytorium: współpracownicy, podwykonawcy, podłączone narzędzia i usługi, a jeśli repozytorium jest lub kiedyś stanie się publiczne, cały internet. Takie wycieki są częste, a klucze często działają latami: GitGuardian naliczył 28,65 mln nowych sekretów w publicznych commitach na GitHubie w 2025 roku (o 34% więcej niż w 2024), a spośród kluczy, które wyciekły i działały w 2022 roku, ponad 64% działało jeszcze w styczniu 2026.",
    },
    fix: {
      en: [
        "{ignoreStep}",
        "Stop tracking the file without deleting it from your computer: run `git rm --cached {file}`, then commit and push. A .gitignore rule alone doesn't affect files that are already committed.",
        "Replace every key and password from the file (see \"Replace the key\" below). This is the step that actually protects you, because the old values stay in the history.",
        "If the repository is or ever was public, consider also removing the file from the history with git filter-repo (see GitHub's guide below). Copies can survive in forks, clones and cached views, so this doesn't replace the previous step.",
        "Put the real values in your hosting provider's environment variable settings, and keep a .env.example with the variable names and empty values, so others know what to set.",
      ],
      pl: [
        "{ignoreStepPl}",
        "Przestań śledzić plik, nie usuwając go z komputera: uruchom `git rm --cached {file}`, a potem zrób commit i push. Sama reguła w .gitignore nie działa na pliki, które już są w repozytorium.",
        "Wymień każdy klucz i hasło z tego pliku (zobacz „Wymień klucz” poniżej). To ten krok naprawdę Cię chroni, bo stare wartości zostają w historii.",
        "Jeśli repozytorium jest lub kiedykolwiek było publiczne, rozważ też usunięcie pliku z historii narzędziem git filter-repo (zobacz poradnik GitHuba poniżej). Kopie mogą przetrwać w forkach, klonach i widokach z pamięci podręcznej, więc to nie zastępuje poprzedniego kroku.",
        "Prawdziwe wartości ustaw w zmiennych środowiskowych u swojego dostawcy hostingu, a w repozytorium trzymaj .env.example z nazwami zmiennych i pustymi wartościami, żeby inni wiedzieli, co ustawić.",
      ],
    },
    rotate: {
      en: "Treat every value in {file} as leaked, even if the repository is private. For each entry ({names}{more}), create a new key or password in the service it belongs to, revoke the old one, and update the value in your hosting provider's settings and in your local .env. For example, a Supabase database password is reset in the dashboard under Database → Settings. GitHub's own guide says to revoke or rotate a leaked secret first: cleaning the history doesn't make an old key safe.",
      pl: "Traktuj każdą wartość z pliku {file} jak wyciek, nawet jeśli repozytorium jest prywatne. Dla każdego wpisu ({names}{more}) utwórz nowy klucz albo hasło w usłudze, do której należy, unieważnij stare i podmień wartość w ustawieniach hostingu oraz w lokalnym pliku .env. Na przykład hasło do bazy Supabase zmienisz w panelu w Database → Settings. Sam GitHub w swoim poradniku zaleca, żeby najpierw unieważnić lub wymienić wyciekły sekret: czyszczenie historii nie sprawia, że stary klucz jest bezpieczny.",
    },
    variants: {
      tracked: {},
      "not-ignored": {
        title: {
          en: ".env file with secrets isn't in .gitignore",
          pl: "Plik .env z sekretami nie jest w .gitignore",
        },
        what: {
          en: "{file} holds values that look like secrets: {names}{more} ({count} in total), and shipbelt found no .gitignore rule that keeps it out of git. {gitNote}",
          pl: "Plik {file} zawiera wartości, które wyglądają na sekrety: {names}{more} (łącznie: {count}), a shipbelt nie znalazł reguły w .gitignore, która trzymałaby go poza repozytorium git. {gitNotePl}",
        },
        impact: {
          en: "If the file gets committed and pushed, everyone with access to the repository can read these keys and passwords, and so can the whole internet if the repository is public. Deleting the file afterwards doesn't remove it from the history, so you'd have to replace every key. It happens a lot: GitGuardian counted 28.65 million new secrets in public GitHub commits in 2025, 34% more than in 2024.",
          pl: "Jeśli plik trafi do repozytorium i zostanie wypchnięty, te klucze i hasła odczyta każdy, kto ma dostęp do repozytorium, a jeśli jest ono publiczne, cały internet. Późniejsze usunięcie pliku nie kasuje go z historii, więc trzeba by wymienić każdy klucz. To częsty problem: GitGuardian naliczył 28,65 mln nowych sekretów w publicznych commitach na GitHubie w 2025 roku, o 34% więcej niż w 2024.",
        },
        fix: {
          en: [
            "{ignoreStep} A rule in your global gitignore protects only your own computer, not other people or AI tools working on the project.",
            "Check that it works: `git check-ignore {file}` should print the file name.",
            "Check whether the file was ever committed: `git log --all -- {file}`. If it prints anything, run `git rm --cached {file}` (if the file is still tracked), commit, and replace every key from the file (see \"Replace the key\" below).",
            "Put the real values in your hosting provider's environment variable settings, and keep a .env.example with the variable names and empty values.",
          ],
          pl: [
            "{ignoreStepPl} Reguła w globalnym gitignore chroni tylko Twój komputer, a nie inne osoby czy narzędzia AI, które pracują nad projektem.",
            "Sprawdź, czy działa: `git check-ignore {file}` powinno wypisać nazwę pliku.",
            "Sprawdź, czy plik kiedykolwiek trafił do repozytorium: `git log --all -- {file}`. Jeśli coś się wypisze, uruchom `git rm --cached {file}` (jeśli plik jest nadal śledzony), zrób commit i wymień każdy klucz z tego pliku (zobacz „Wymień klucz” poniżej).",
            "Prawdziwe wartości ustaw w zmiennych środowiskowych u swojego dostawcy hostingu, a w repozytorium trzymaj .env.example z nazwami zmiennych i pustymi wartościami.",
          ],
        },
        rotate: {
          en: "If the file has never left your computer, there's nothing to replace. If it was ever committed (see step 3), sent to someone, shared in a ZIP or pasted into a chat, treat every value in it as leaked: create new keys and passwords for {names}{more} in their services, revoke the old ones, and update your hosting provider's settings.",
          pl: "Jeśli plik nigdy nie opuścił Twojego komputera, nie musisz niczego wymieniać. Jeśli kiedykolwiek trafił do repozytorium (zobacz krok 3), został komuś wysłany, udostępniony w ZIP-ie albo wklejony do czatu, traktuj każdą wartość z niego jak wyciek: utwórz nowe klucze i hasła dla {names}{more} w ich usługach, unieważnij stare i podmień je w ustawieniach hostingu.",
        },
      },
      template: {
        title: {
          en: "Example env file holds real secrets",
          pl: "Przykładowy plik env zawiera prawdziwe sekrety",
        },
        what: {
          en: "{file} is an example file, the kind that is meant to be shared and committed, but it holds values in the format of real keys or passwords: {names}{more} ({count} in total). {gitNote}",
          pl: "Plik {file} to plik przykładowy, czyli taki, który ma być udostępniany i trafia do repozytorium, ale zawiera wartości w formacie prawdziwych kluczy lub haseł: {names}{more} (łącznie: {count}). {gitNotePl}",
        },
        impact: {
          en: "Example files end up everywhere: in the repository, in forks, in tutorials and in chats with AI tools. Anyone who sees this one can use the keys, and they keep working until you replace them. It happens a lot: GitGuardian counted 28.65 million new secrets in public GitHub commits in 2025.",
          pl: "Pliki przykładowe trafiają wszędzie: do repozytorium, do forków, do poradników i do rozmów z narzędziami AI. Każdy, kto zobaczy ten plik, może użyć tych kluczy, a działają one, dopóki ich nie wymienisz. To częsty problem: GitGuardian naliczył 28,65 mln nowych sekretów w publicznych commitach na GitHubie w 2025 roku.",
        },
        fix: {
          en: [
            "Replace every real value in {file} with a placeholder or leave it empty (for example API_KEY= or API_KEY=your-key-here). Keep the real values only in your own .env, which .gitignore should exclude.",
            "Replace every key and password that was in the file (see \"Replace the key\" below): removing them from the file doesn't make them safe, because copies stay in the git history and wherever the file was shared.",
            "Check that .gitignore excludes your real env files (.env, .env.*) but not the example file.",
          ],
          pl: [
            "Zamień każdą prawdziwą wartość w pliku {file} na tekst zastępczy albo zostaw ją pustą (np. API_KEY= albo API_KEY=your-key-here). Prawdziwe wartości trzymaj tylko we własnym pliku .env, który .gitignore powinien wykluczać.",
            "Wymień każdy klucz i hasło, które były w tym pliku (zobacz „Wymień klucz” poniżej): usunięcie ich z pliku nie sprawia, że są bezpieczne, bo kopie zostają w historii git i wszędzie tam, gdzie plik był udostępniony.",
            "Sprawdź, czy .gitignore wyklucza Twoje prawdziwe pliki env (.env, .env.*), ale nie plik przykładowy.",
          ],
        },
        rotate: {
          en: "If this file was ever committed, pushed or shared (example files usually are), treat every value in it as leaked: for each entry ({names}{more}) create a new key or password in the service it belongs to, revoke the old one, and update your hosting provider's settings and your local .env.",
          pl: "Jeśli ten plik kiedykolwiek trafił do repozytorium, został wypchnięty albo udostępniony (pliki przykładowe zwykle są), traktuj każdą wartość z niego jak wyciek: dla każdego wpisu ({names}{more}) utwórz nowy klucz albo hasło w usłudze, do której należy, unieważnij stare i podmień wartość w ustawieniach hostingu oraz w lokalnym pliku .env.",
        },
      },
      "ignored-unknown": {
        title: {
          en: ".env file with secrets: check that it was never committed",
          pl: "Plik .env z sekretami: sprawdź, czy nigdy nie trafił do repozytorium",
        },
        what: {
          en: "{file} holds values in the format of real keys: {names}{more} ({count} in total). .gitignore excludes it, which is right, but shipbelt had no git information here, so it can't tell whether the file was committed before that rule was added. If this folder is a download of the repository (GitHub's \"Download ZIP\" contains only committed files), it was. If git never tracked the file, there's nothing to do.",
          pl: "Plik {file} zawiera wartości w formacie prawdziwych kluczy: {names}{more} (łącznie: {count}). .gitignore go wyklucza i tak powinno być, ale shipbelt nie miał tu informacji z git, więc nie wie, czy plik nie trafił do repozytorium, zanim dodano tę regułę. Jeśli ten folder został pobrany z repozytorium (opcja „Download ZIP” na GitHubie zawiera tylko pliki z repozytorium), to trafił. Jeśli git nigdy nie śledził tego pliku, nie musisz nic robić.",
        },
        impact: {
          en: "If the file was ever committed, everyone with access to the repository can read these keys in its history, even though .gitignore excludes the file now, and so can the whole internet if the repository is public.",
          pl: "Jeśli plik kiedykolwiek trafił do repozytorium, każdy, kto ma do niego dostęp, odczyta te klucze z jego historii, choć .gitignore teraz wyklucza ten plik, a jeśli repozytorium jest publiczne, cały internet.",
        },
        fix: {
          en: [
            "In the project folder, run `git log --all -- {file}`. If it prints nothing, the file was never committed and you can stop here.",
            "If it prints commits, run `git ls-files {file}`: if that prints the file name, stop tracking it with `git rm --cached {file}` and commit.",
            "Then replace every key from the file (see \"Replace the key\" below), because the old values stay in the history.",
          ],
          pl: [
            "W folderze projektu uruchom `git log --all -- {file}`. Jeśli nic się nie wypisze, plik nigdy nie trafił do repozytorium i na tym możesz skończyć.",
            "Jeśli wypiszą się commity, uruchom `git ls-files {file}`: jeśli wypisze się nazwa pliku, przestań go śledzić przez `git rm --cached {file}` i zrób commit.",
            "Potem wymień każdy klucz z tego pliku (zobacz „Wymień klucz” poniżej), bo stare wartości zostają w historii.",
          ],
        },
        rotate: {
          en: "Only if the file was ever committed (step 1), sent to someone or shared: create new keys for {names}{more} in their services, revoke the old ones, and update your hosting provider's settings. If it never left your computer, there's nothing to replace.",
          pl: "Tylko jeśli plik kiedykolwiek trafił do repozytorium (krok 1), został komuś wysłany albo udostępniony: utwórz nowe klucze dla {names}{more} w ich usługach, unieważnij stare i podmień je w ustawieniach hostingu. Jeśli nigdy nie opuścił Twojego komputera, nie musisz niczego wymieniać.",
        },
      },
      "default-password": {
        title: {
          en: "Committed env file sets a well-known default password",
          pl: "Plik env w repozytorium ustawia powszechnie znane domyślne hasło",
        },
        what: {
          en: "{file} is committed to your git repository and sets {names}{more} to a password copied from the official Docker image docs, such as mysecretpassword. That's fine for a database that runs only on your computer, but the password is public: if a server or a database reachable from the internet uses it, anyone can log in.",
          pl: "Plik {file} jest w Twoim repozytorium git i ustawia {names}{more} na hasło skopiowane z oficjalnej dokumentacji obrazu Dockera, np. mysecretpassword. To w porządku dla bazy, która działa tylko na Twoim komputerze, ale to hasło jest publiczne: jeśli używa go serwer albo baza dostępna z internetu, każdy może się zalogować.",
        },
        impact: {
          en: "Bots constantly search the internet for databases that accept default passwords. A database that accepts one can be read, wiped or held for ransom soon after it goes online.",
          pl: "Boty cały czas szukają w internecie baz, które przyjmują domyślne hasła. Taką bazę można odczytać, wyczyścić albo zaszyfrować dla okupu wkrótce po jej uruchomieniu.",
        },
        fix: {
          en: [
            "If this file is only for local development, you can keep it: make sure no server or cloud database uses these passwords.",
            "If a real server uses it, set a new strong password there, keep it in your hosting provider's environment variable settings, and stop tracking the file: `git rm --cached {file}`, then commit.",
            "Don't expose the database port to the internet: in Docker, publish it only on 127.0.0.1 (for example 127.0.0.1:5432:5432).",
          ],
          pl: [
            "Jeśli ten plik służy tylko do pracy lokalnej, możesz go zostawić: upewnij się, że żaden serwer ani baza w chmurze nie używa tych haseł.",
            "Jeśli używa go prawdziwy serwer, ustaw tam nowe, silne hasło, trzymaj je w zmiennych środowiskowych u dostawcy hostingu i przestań śledzić plik: `git rm --cached {file}`, a potem zrób commit.",
            "Nie wystawiaj portu bazy do internetu: w Dockerze publikuj go tylko na 127.0.0.1 (np. 127.0.0.1:5432:5432).",
          ],
        },
        rotate: {
          en: "If any server or cloud database uses one of these passwords ({names}{more}), change it there now and keep the new one only in your hosting provider's settings.",
          pl: "Jeśli któregoś z tych haseł ({names}{more}) używa serwer albo baza w chmurze, zmień je tam od razu, a nowe trzymaj tylko w ustawieniach hostingu.",
        },
      },
    },
  },
  prompts: {
    generic: {
      en: "My env file {file} is committed to my git repository and contains secrets ({names}{more}). Help me fix this. Never print, repeat or log any value from the file; refer to variables by name only. 1) Add {ignoreLines} to .gitignore, keeping the existing rules. 2) Stop tracking the file but keep it on my disk (git rm --cached {file}), and commit. 3) Create or update .env.example with the same variable names and empty values. 4) Give me a checklist with each variable name and the service where I must create a new key or password and revoke the old one. 5) Tell me whether I should also remove the file from the git history with git filter-repo, and remind me that the keys must be replaced either way, because old commits, forks and clones keep the old values.",
      pl: "Mój plik środowiskowy {file} jest w repozytorium git i zawiera sekrety ({names}{more}). Pomóż mi to naprawić. Nigdy nie wypisuj, nie powtarzaj ani nie loguj żadnej wartości z tego pliku; do zmiennych odwołuj się tylko po nazwie. 1) Dopisz {ignoreLinesPl} do .gitignore, zostawiając istniejące reguły. 2) Przestań śledzić plik, ale zostaw go na dysku (git rm --cached {file}), i zrób commit. 3) Utwórz lub zaktualizuj .env.example z tymi samymi nazwami zmiennych i pustymi wartościami. 4) Daj mi listę kontrolną z nazwą każdej zmiennej i usługą, w której muszę utworzyć nowy klucz lub hasło i unieważnić stare. 5) Powiedz, czy warto też usunąć plik z historii git narzędziem git filter-repo, i przypomnij mi, że klucze i tak trzeba wymienić, bo stare commity, forki i klony zachowują stare wartości.",
    },
    builder: {
      en: "Security fix: my project's .env file with secret keys ({names}{more}) has been saved to the code repository (for example the connected GitHub repository). Don't show, repeat or copy any of the values. 1) Move every secret the app needs to the project's secrets or environment variable settings (for example Supabase Edge Function secrets) instead of a file. 2) {ignoreBuilder} 3) Remove the .env file from the repository and create .env.example with the same variable names and empty values. Values meant for the browser that are public by design, like the Supabase URL and anon key, can stay where they are. 4) Tell me which keys I now have to replace and in which service, by variable name only.",
      pl: "Poprawka bezpieczeństwa: plik .env mojego projektu z kluczami sekretnymi ({names}{more}) trafił do repozytorium kodu (np. podłączonego repozytorium GitHub). Nie pokazuj, nie powtarzaj ani nie kopiuj żadnej z tych wartości. 1) Przenieś każdy sekret, którego potrzebuje aplikacja, do ustawień sekretów lub zmiennych środowiskowych projektu (np. sekretów Supabase Edge Functions), zamiast trzymać go w pliku. 2) {ignoreBuilderPl} 3) Usuń plik .env z repozytorium i utwórz .env.example z tymi samymi nazwami zmiennych i pustymi wartościami. Wartości przeznaczone dla przeglądarki i publiczne z założenia, jak adres URL Supabase i klucz anon, mogą zostać tam, gdzie są. 4) Napisz, które klucze muszę teraz wymienić i w jakiej usłudze, podając tylko nazwy zmiennych.",
    },
    agent: {
      en: "Fix a security issue: {file} is tracked by git and contains secrets ({names}{more}). Never print, cat, echo or log values from it; if you need to see what it defines, list variable names only (for example grep -oE '^[A-Za-z_][A-Za-z0-9_]*=' {file}). 1) Add {ignoreLines} to the root .gitignore, keeping existing rules. 2) Run git rm --cached {file} (the file stays on disk) and commit with a message like \"Stop tracking {file}\". 3) Create or update .env.example with every variable name from {file} and empty values. 4) Check for other committed env files with git ls-files | grep -i env, and run git log --all --oneline -- {file} to see which commits contain it. 5) Don't rewrite history or force-push without asking me; tell me whether git filter-repo is worth it for this repository. 6) Give me a checklist of the variable names whose keys or passwords I must replace, with the service each belongs to. Do not print any value.",
      pl: "Napraw problem bezpieczeństwa: plik {file} jest śledzony przez git i zawiera sekrety ({names}{more}). Nigdy nie wypisuj, nie używaj cat ani echo i nie loguj wartości z tego pliku; jeśli musisz sprawdzić, co definiuje, wypisz tylko nazwy zmiennych (np. grep -oE '^[A-Za-z_][A-Za-z0-9_]*=' {file}). 1) Dopisz {ignoreLinesPl} do .gitignore w katalogu głównym, zostawiając istniejące reguły. 2) Uruchom git rm --cached {file} (plik zostaje na dysku) i zrób commit z opisem w rodzaju \"Stop tracking {file}\". 3) Utwórz lub zaktualizuj .env.example ze wszystkimi nazwami zmiennych z {file} i pustymi wartościami. 4) Sprawdź, czy w repozytorium są inne pliki env (git ls-files | grep -i env), i uruchom git log --all --oneline -- {file}, żeby zobaczyć, które commity go zawierają. 5) Nie przepisuj historii i nie rób force-push bez pytania mnie; powiedz, czy git filter-repo ma sens w tym repozytorium. 6) Daj mi listę nazw zmiennych, których klucze lub hasła muszę wymienić, z usługą, do której należy każda z nich. Nie wypisuj żadnej wartości.",
    },
  },
  promptVariants: {
    "not-ignored": {
      generic: {
        en: "My env file {file} contains secrets ({names}{more}) and no .gitignore rule excludes it, so it could easily be committed. Never print, repeat or log any value from the file; refer to variables by name only. 1) Add {ignoreLines} to .gitignore, keeping the existing rules. 2) Create or update .env.example with the same variable names and empty values. 3) Tell me how to check whether the file was ever committed (git log --all -- {file}) and what to do if it was: stop tracking it with git rm --cached and replace every key in it.",
        pl: "Mój plik środowiskowy {file} zawiera sekrety ({names}{more}) i żadna reguła w .gitignore go nie wyklucza, więc łatwo może trafić do repozytorium. Nigdy nie wypisuj, nie powtarzaj ani nie loguj żadnej wartości z tego pliku; do zmiennych odwołuj się tylko po nazwie. 1) Dopisz {ignoreLinesPl} do .gitignore, zostawiając istniejące reguły. 2) Utwórz lub zaktualizuj .env.example z tymi samymi nazwami zmiennych i pustymi wartościami. 3) Powiedz mi, jak sprawdzić, czy plik kiedykolwiek trafił do repozytorium (git log --all -- {file}), i co zrobić, jeśli tak: przestać go śledzić przez git rm --cached i wymienić każdy klucz, który w nim jest.",
      },
      builder: {
        en: "Security check: my project has a .env file with secret keys ({names}{more}), and .gitignore doesn't exclude it, so it can end up in the code repository (for example on GitHub). Don't show, repeat or copy any of the values. {ignoreBuilder} Create .env.example with the same variable names and empty values. If the published app needs these secrets, tell me where to set them in the project's secrets or environment variable settings. If the project is connected to GitHub, tell me how to check whether the .env file is already there.",
        pl: "Sprawdzenie bezpieczeństwa: mój projekt ma plik .env z kluczami sekretnymi ({names}{more}), a .gitignore go nie wyklucza, więc może trafić do repozytorium kodu (np. na GitHuba). Nie pokazuj, nie powtarzaj ani nie kopiuj żadnej z tych wartości. {ignoreBuilderPl} Utwórz .env.example z tymi samymi nazwami zmiennych i pustymi wartościami. Jeśli opublikowana aplikacja potrzebuje tych sekretów, powiedz mi, gdzie ustawić je w ustawieniach sekretów lub zmiennych środowiskowych projektu. Jeśli projekt jest połączony z GitHubem, powiedz mi, jak sprawdzić, czy plik .env już tam jest.",
      },
      agent: {
        en: "{file} contains secrets ({names}{more}) and no .gitignore rule excludes it. Never print, cat, echo or log values from it; if you need to see what it defines, list variable names only (for example grep -oE '^[A-Za-z_][A-Za-z0-9_]*=' {file}). 1) Add {ignoreLines} to the root .gitignore, keeping existing rules, and confirm with git check-ignore {file}. 2) Create or update .env.example with every variable name and empty values. 3) Run git log --all --oneline -- {file}: if it prints anything, the file is in the history; untrack it with git rm --cached {file} if git ls-files still lists it, commit, and remind me to replace every key from the file. Don't rewrite history or force-push without asking me. Do not print any value.",
        pl: "Plik {file} zawiera sekrety ({names}{more}) i żadna reguła w .gitignore go nie wyklucza. Nigdy nie wypisuj, nie używaj cat ani echo i nie loguj wartości z tego pliku; jeśli musisz sprawdzić, co definiuje, wypisz tylko nazwy zmiennych (np. grep -oE '^[A-Za-z_][A-Za-z0-9_]*=' {file}). 1) Dopisz {ignoreLinesPl} do .gitignore w katalogu głównym, zostawiając istniejące reguły, i potwierdź to przez git check-ignore {file}. 2) Utwórz lub zaktualizuj .env.example ze wszystkimi nazwami zmiennych i pustymi wartościami. 3) Uruchom git log --all --oneline -- {file}: jeśli coś się wypisze, plik jest w historii; jeśli git ls-files nadal go pokazuje, przestań go śledzić przez git rm --cached {file}, zrób commit i przypomnij mi, żeby wymienić każdy klucz z tego pliku. Nie przepisuj historii i nie rób force-push bez pytania mnie. Nie wypisuj żadnej wartości.",
      },
    },
    template: {
      generic: {
        en: "My example env file {file} contains real secrets ({names}{more}) instead of placeholders. Never print, repeat or log any value from the file; refer to variables by name only. 1) Replace every value in {file} with an empty value or a placeholder like your-key-here, keeping the variable names and comments. 2) Make sure my real values live only in .env files that .gitignore excludes, and that .gitignore doesn't exclude {file}. 3) Give me a checklist with each variable name and the service where I must create a new key or password and revoke the old one, because the old values stay in the git history.",
        pl: "Mój przykładowy plik env {file} zawiera prawdziwe sekrety ({names}{more}) zamiast tekstów zastępczych. Nigdy nie wypisuj, nie powtarzaj ani nie loguj żadnej wartości z tego pliku; do zmiennych odwołuj się tylko po nazwie. 1) Zamień każdą wartość w {file} na pustą albo na tekst zastępczy w rodzaju your-key-here, zostawiając nazwy zmiennych i komentarze. 2) Upewnij się, że moje prawdziwe wartości są tylko w plikach .env wykluczonych w .gitignore i że .gitignore nie wyklucza {file}. 3) Daj mi listę kontrolną z nazwą każdej zmiennej i usługą, w której muszę utworzyć nowy klucz lub hasło i unieważnić stare, bo stare wartości zostają w historii git.",
      },
      builder: {
        en: "Security fix: my project's example env file contains real secret keys ({names}{more}) instead of placeholders. Don't show, repeat or copy any of the values. Replace every value in the example file with an empty value or a placeholder like your-key-here, keep the variable names, and move the real secrets to the project's secrets or environment variable settings. Then tell me which keys I now have to replace and in which service, by variable name only.",
        pl: "Poprawka bezpieczeństwa: przykładowy plik env mojego projektu zawiera prawdziwe klucze sekretne ({names}{more}) zamiast tekstów zastępczych. Nie pokazuj, nie powtarzaj ani nie kopiuj żadnej z tych wartości. Zamień każdą wartość w pliku przykładowym na pustą albo na tekst zastępczy w rodzaju your-key-here, zostaw nazwy zmiennych, a prawdziwe sekrety przenieś do ustawień sekretów lub zmiennych środowiskowych projektu. Potem napisz, które klucze muszę teraz wymienić i w jakiej usłudze, podając tylko nazwy zmiennych.",
      },
      agent: {
        en: "Fix a security issue: {file} is an example env file but holds real secrets ({names}{more}). Never print, cat, echo or log values from it; if you need to see what it defines, list variable names only (for example grep -oE '^[A-Za-z_][A-Za-z0-9_]*=' {file}). 1) Rewrite {file} so that every value is empty or a placeholder like your-key-here, keeping names and comments; don't copy the old values anywhere. 2) Check with git check-ignore that {file} is not ignored and that .env and .env.* are. 3) Run git log --all --oneline -- {file} to see which commits contain the values. 4) Don't rewrite history or force-push without asking me. 5) Give me a checklist of the variable names whose keys or passwords I must replace, with the service each belongs to. Do not print any value.",
        pl: "Napraw problem bezpieczeństwa: {file} to przykładowy plik env, ale zawiera prawdziwe sekrety ({names}{more}). Nigdy nie wypisuj, nie używaj cat ani echo i nie loguj wartości z tego pliku; jeśli musisz sprawdzić, co definiuje, wypisz tylko nazwy zmiennych (np. grep -oE '^[A-Za-z_][A-Za-z0-9_]*=' {file}). 1) Przepisz {file} tak, żeby każda wartość była pusta albo była tekstem zastępczym w rodzaju your-key-here, zostawiając nazwy i komentarze; nie kopiuj nigdzie starych wartości. 2) Sprawdź przez git check-ignore, że {file} nie jest ignorowany, a .env i .env.* są. 3) Uruchom git log --all --oneline -- {file}, żeby zobaczyć, które commity zawierają te wartości. 4) Nie przepisuj historii i nie rób force-push bez pytania mnie. 5) Daj mi listę nazw zmiennych, których klucze lub hasła muszę wymienić, z usługą, do której należy każda z nich. Nie wypisuj żadnej wartości.",
      },
    },
    "ignored-unknown": {
      generic: {
        en: "My env file {file} contains secrets ({names}{more}). .gitignore excludes it, but I'm not sure it was never committed. Never print, repeat or log any value from the file; refer to variables by name only. Tell me how to check with git log --all -- {file} whether it is in the history, and what to do if it is: stop tracking it with git rm --cached and replace every key in it. Don't rewrite history without asking me.",
        pl: "Mój plik środowiskowy {file} zawiera sekrety ({names}{more}). .gitignore go wyklucza, ale nie mam pewności, że nigdy nie trafił do repozytorium. Nigdy nie wypisuj, nie powtarzaj ani nie loguj żadnej wartości z tego pliku; do zmiennych odwołuj się tylko po nazwie. Powiedz mi, jak przez git log --all -- {file} sprawdzić, czy jest w historii, i co zrobić, jeśli tak: przestać go śledzić przez git rm --cached i wymienić każdy klucz, który w nim jest. Nie przepisuj historii bez pytania mnie.",
      },
      builder: {
        en: "Security check: my project has a .env file with secret keys ({names}{more}). It's excluded by .gitignore, but I'm not sure it never reached the code repository (for example the connected GitHub repository). Don't show, repeat or copy any of the values. Tell me how to check whether it's in the repository or its history. If it is, remove it from the repository, move the secrets to the project's secrets or environment variable settings, and tell me which keys I have to replace, by variable name only.",
        pl: "Sprawdzenie bezpieczeństwa: mój projekt ma plik .env z kluczami sekretnymi ({names}{more}). .gitignore go wyklucza, ale nie mam pewności, że nigdy nie trafił do repozytorium kodu (np. podłączonego repozytorium GitHub). Nie pokazuj, nie powtarzaj ani nie kopiuj żadnej z tych wartości. Powiedz mi, jak sprawdzić, czy jest w repozytorium albo w jego historii. Jeśli tak, usuń go z repozytorium, przenieś sekrety do ustawień sekretów lub zmiennych środowiskowych projektu i napisz, które klucze muszę wymienić, podając tylko nazwy zmiennych.",
      },
      agent: {
        en: "{file} contains secrets ({names}{more}); .gitignore excludes it, but it may have been committed before. Never print, cat, echo or log values from it. 1) Run git log --all --oneline -- {file}. If it prints nothing, tell me the file was never committed and stop. 2) Otherwise, if git ls-files {file} lists it, run git rm --cached {file} and commit. 3) Remind me to replace every key from the file, by variable name, with the service each belongs to. Don't rewrite history or force-push without asking me. Do not print any value.",
        pl: "Plik {file} zawiera sekrety ({names}{more}); .gitignore go wyklucza, ale plik mógł wcześniej trafić do repozytorium. Nigdy nie wypisuj, nie używaj cat ani echo i nie loguj wartości z tego pliku. 1) Uruchom git log --all --oneline -- {file}. Jeśli nic się nie wypisze, powiedz mi, że plik nigdy nie trafił do repozytorium, i zakończ. 2) W przeciwnym razie, jeśli git ls-files {file} go pokazuje, uruchom git rm --cached {file} i zrób commit. 3) Przypomnij mi, żeby wymienić każdy klucz z tego pliku, podając nazwę zmiennej i usługę, do której należy. Nie przepisuj historii i nie rób force-push bez pytania mnie. Nie wypisuj żadnej wartości.",
      },
    },
    "default-password": {
      generic: {
        en: "My committed env file {file} sets {names}{more} to a well-known default password from the Docker docs. Never print, repeat or log any value from the file; refer to variables by name only. Check whether anything outside local development (deployment configs, CI, docker-compose files for servers) uses these variables. If something does, move the values to environment variable settings with a new strong password and stop tracking the file with git rm --cached. If the file is only for local development, tell me so and make sure the database port is published only on 127.0.0.1.",
        pl: "Mój plik env {file}, który jest w repozytorium, ustawia {names}{more} na powszechnie znane domyślne hasło z dokumentacji Dockera. Nigdy nie wypisuj, nie powtarzaj ani nie loguj żadnej wartości z tego pliku; do zmiennych odwołuj się tylko po nazwie. Sprawdź, czy coś poza pracą lokalną (konfiguracje wdrożeń, CI, pliki docker-compose dla serwerów) używa tych zmiennych. Jeśli tak, przenieś wartości do zmiennych środowiskowych z nowym, silnym hasłem i przestań śledzić plik przez git rm --cached. Jeśli plik służy tylko do pracy lokalnej, powiedz mi o tym i upewnij się, że port bazy jest publikowany tylko na 127.0.0.1.",
      },
      builder: {
        en: "Security check: my project's env file sets a database password ({names}{more}) to a well-known default from the Docker docs, and the file is in the code repository. Don't show, repeat or copy any of the values. If the published app or any server uses this password, replace it with a new strong one kept in the project's secrets or environment variable settings; if it's only for local development, tell me so.",
        pl: "Sprawdzenie bezpieczeństwa: plik env mojego projektu ustawia hasło do bazy ({names}{more}) na powszechnie znaną wartość domyślną z dokumentacji Dockera, a plik jest w repozytorium kodu. Nie pokazuj, nie powtarzaj ani nie kopiuj żadnej z tych wartości. Jeśli opublikowana aplikacja albo jakiś serwer używa tego hasła, zastąp je nowym, silnym hasłem trzymanym w ustawieniach sekretów lub zmiennych środowiskowych projektu; jeśli plik służy tylko do pracy lokalnej, powiedz mi o tym.",
      },
      agent: {
        en: "{file} is tracked by git and sets {names}{more} to a well-known default password from the Docker docs. Never print, cat, echo or log values from it. 1) Search the repository (docker-compose files, deployment and CI configs) for where these variables are used. 2) If anything runs outside local development with them, tell me, move the password to environment variable settings with a new strong value, run git rm --cached {file} and commit. 3) Make sure docker-compose files publish database ports only on 127.0.0.1. Do not print any value.",
        pl: "Plik {file} jest śledzony przez git i ustawia {names}{more} na powszechnie znane domyślne hasło z dokumentacji Dockera. Nigdy nie wypisuj, nie używaj cat ani echo i nie loguj wartości z tego pliku. 1) Przeszukaj repozytorium (pliki docker-compose, konfiguracje wdrożeń i CI), żeby znaleźć miejsca, gdzie używane są te zmienne. 2) Jeśli coś działa z nimi poza pracą lokalną, powiedz mi o tym, przenieś hasło do zmiennych środowiskowych z nową, silną wartością, uruchom git rm --cached {file} i zrób commit. 3) Upewnij się, że pliki docker-compose publikują porty baz tylko na 127.0.0.1. Nie wypisuj żadnej wartości.",
      },
    },
  },
  references: [
    { label: "GitHub Docs: Removing sensitive data from a repository", url: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository" },
    { label: "GitGuardian: The State of Secrets Sprawl 2026", url: "https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/" },
    { label: "Git documentation: gitignore", url: "https://git-scm.com/docs/gitignore" },
    { label: "Supabase: How do I reset my database password?", url: "https://supabase.com/docs/guides/troubleshooting/how-do-i-reset-my-supabase-database-password-oTs5sB" },
  ],
  check(ctx) {
    const out: Finding[] = [];
    for (const file of ctx.files) {
      if (file.kind !== "env" || FIXTURE_DIR.test(file.path)) continue;
      const finding = fileFinding(ctx, file);
      if (finding) out.push(finding);
    }
    return out;
  },
};
