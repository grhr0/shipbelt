import { isEnvTemplate, isTestFile } from "../classify.js";
import { looksSecretName, parseEnv, PUBLIC_ENV_PREFIXES, publicPrefixOf, withoutPublicPrefix, type EnvEntry } from "../env.js";
import { endsAmongJsxChildren } from "../jsx-lines.js";
import { findProviderSecrets, findSupabaseKeys, findSupabaseSecrets, providerVars, searchPrefix, type SecretMatch } from "../secrets.js";
import type { Finding, Rule, ScannedFile } from "../types.js";

const RULE_ID = "public-env-secret";

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

const NOT_SECRET_VALUE = /^(?:true|false|yes|no|on|off|null|undefined|none|-?\d+(?:\.\d+)?)$/i;

/** A URL without credentials and without a long random path segment (webhook URLs have one). */
function plainUrl(value: string): boolean {
  const m = /^https?:\/\/[^\s/@?#]+(\/[^\s@?#]*)?$/i.exec(value);
  return !!m && !/[A-Za-z0-9_-]{20,}/.test(m[1] ?? "");
}

/** Values that are fine in a browser even when the variable's name says otherwise. */
function publicValue(name: string, value: string): boolean {
  if (!value) return false;
  if (NOT_SECRET_VALUE.test(value) || plainUrl(value)) return true;
  if (findSupabaseKeys(value).some((key) => key.type === "public")) return true;
  if (/^pk_(?:live|test)_/.test(value)) return true;
  // Firebase web and Maps keys share the AIza… format and are public by design.
  return /^AIza/.test(value) && /FIREBASE|MAPS|PLACES|RECAPTCHA/i.test(name);
}

/**
 * Provider secrets in an env value. The variable name is part of the context, so a
 * Google key counts in `VITE_GEMINI_API_KEY` and not in `VITE_FIREBASE_API_KEY`.
 */
function providerSecretsIn(entry: EnvEntry): SecretMatch[] {
  const head = `${entry.name}=`;
  return findProviderSecrets(head + entry.value)
    .filter((s) => s.index >= head.length)
    .map((s) => ({ ...s, index: s.index - head.length }));
}

// ---------------------------------------------------------------------------
// Variables for the texts
// ---------------------------------------------------------------------------

/** What the framework's own documentation says (checked against the pages in `references`). */
const DOCS: Record<string, { en: string; pl: string }> = {
  VITE_: {
    en: "Vite's documentation says VITE_ variables should not contain sensitive information such as API keys.",
    pl: "Dokumentacja Vite mówi wprost, że zmienne VITE_ nie powinny zawierać poufnych informacji, takich jak klucze API.",
  },
  NEXT_PUBLIC_: {
    en: "Next.js's documentation says NEXT_PUBLIC_ values are inlined into any JavaScript sent to the browser.",
    pl: "Dokumentacja Next.js mówi, że wartości NEXT_PUBLIC_ są wstawiane do każdego kodu JavaScript wysyłanego do przeglądarki.",
  },
  EXPO_PUBLIC_: {
    en: "Expo's documentation says EXPO_PUBLIC_ variables are visible in plain text in the compiled app.",
    pl: "Dokumentacja Expo mówi, że zmienne EXPO_PUBLIC_ są widoczne zwykłym tekstem w skompilowanej aplikacji.",
  },
  REACT_APP_: {
    en: "Create React App's documentation says these variables are embedded into the build, so anyone can view them by inspecting your app's files.",
    pl: "Dokumentacja Create React App mówi, że te zmienne są wbudowywane w aplikację, więc każdy może je zobaczyć, przeglądając jej pliki.",
  },
};

function variableVars(name: string, prefix: string): Record<string, string> {
  const docs = DOCS[prefix];
  return {
    variable: name,
    prefix,
    suggested: withoutPublicPrefix(name),
    docs: docs ? ` ${docs.en}` : "",
    docsPl: docs ? ` ${docs.pl}` : "",
  };
}

const LLM = {
  en: "send requests to the AI service that you pay for",
  pl: "wysyłać do usługi AI zapytania, za które płacisz Ty",
};

/** What someone holding the key can do, as a phrase after "and". */
const ABUSE: Record<string, { en: string; pl: string }> = {
  openai: LLM,
  anthropic: LLM,
  openrouter: LLM,
  groq: LLM,
  xai: LLM,
  gemini: LLM,
  perplexity: LLM,
  replicate: {
    en: "run AI models that you pay for",
    pl: "uruchamiać modele AI, za które płacisz Ty",
  },
  huggingface: {
    en: "use your Hugging Face account, depending on the token's permissions",
    pl: "korzystać z Twojego konta Hugging Face, zależnie od uprawnień tokenu",
  },
  stripe: {
    en: "read your customers' and payments' data and make changes in your Stripe account, such as refunds",
    pl: "czytać dane Twoich klientów i płatności oraz wprowadzać zmiany na Twoim koncie Stripe, np. robić zwroty",
  },
  github: {
    en: "read or change your code and repositories, depending on the token's permissions",
    pl: "czytać lub zmieniać Twój kod i repozytoria, zależnie od uprawnień tokenu",
  },
  aws: {
    en: "together with the secret access key that is usually stored next to it, use your AWS account within the key's permissions, for example start servers that you pay for",
    pl: "razem z kluczem tajnym (secret access key), który zwykle jest zapisany obok, korzystać z Twojego konta AWS w granicach uprawnień klucza, np. uruchamiać serwery na Twój koszt",
  },
  sendgrid: {
    en: "send emails from your account, for example phishing in your name",
    pl: "wysyłać e-maile z Twojego konta, np. phishing w Twoim imieniu",
  },
  resend: {
    en: "send emails from your domain, for example phishing in your name",
    pl: "wysyłać e-maile z Twojej domeny, np. phishing w Twoim imieniu",
  },
  slack: {
    en: "read and post messages in your Slack workspace, depending on the token's permissions",
    pl: "czytać i wysyłać wiadomości w Twoim Slacku, zależnie od uprawnień tokenu",
  },
  "private-key": {
    en: "act as your server or service account",
    pl: "podszywać się pod Twój serwer albo konto usługi",
  },
};

const ABUSE_FALLBACK = {
  en: "use the service in your name and at your cost",
  pl: "korzystać z usługi w Twoim imieniu i na Twój koszt",
};

function secretVars(secret: SecretMatch): Record<string, string> {
  const abuse = ABUSE[secret.provider] ?? ABUSE_FALLBACK;
  return {
    ...providerVars(secret.provider),
    abuse: abuse.en,
    abusePl: abuse.pl,
    keyPrefix: searchPrefix(secret.provider, secret.value),
  };
}

// ---------------------------------------------------------------------------
// References in source code
// ---------------------------------------------------------------------------

/** Source files whose references can end up in a bundle (no Markdown, no type declarations). */
const CODE_FILE = /\.(?:[cm]?[jt]sx?|vue|svelte|astro|html?)$/i;
const DECLARATION = /\.d\.[cm]?ts$/i;
const DB_URL_NAME = /DATABASE_URL|DB_URL|POSTGRES_URL|MONGODB_URI/i;

const ENV_OBJECT = String.raw`(?:import\.meta\.env|process\.env)`;
const MEMBER = new RegExp(String.raw`\b${ENV_OBJECT}\??\.([A-Za-z_][A-Za-z0-9_]*)`, "g");
const BRACKET = new RegExp(String.raw`\b${ENV_OBJECT}(?:\?\.)?\[\s*(["'\x60])([A-Za-z_][A-Za-z0-9_]*)\1\s*\]`, "g");
const DESTRUCTURE = new RegExp(String.raw`\{([^{}]*)\}\s*=\s*${ENV_OBJECT}\b(?!\s*[.[?])`, "g");
const SVELTE_STATIC = /\bimport\s*\{([^{}]*)\}\s*from\s*["']\$env\/static\/public["']/g;
const SVELTE_DYNAMIC = /["']\$env\/dynamic\/public["']/;
const DYNAMIC_MEMBER = /\benv\.(PUBLIC_[A-Za-z0-9_]+)/g;
/** Vite replaces `%VITE_X%` in index.html. */
const HTML_VAR = /%([A-Z][A-Z0-9_]*)%/g;
const LIST_NAME = /(^|,)\s*([A-Za-z_][A-Za-z0-9_]*)/g;

interface EnvRef {
  name: string;
  index: number;
}

/** Approximate: the reference sits in a `//` or `/* … *\/` line comment, or an HTML comment line. */
function inComment(content: string, index: number): boolean {
  const before = content.slice(content.lastIndexOf("\n", index - 1) + 1, index);
  return /^\s*(?:\/\/|\/?\*|<!--)/.test(before) || /(?:^|[\s;{}(),])\/\//.test(before);
}

/** Names listed in `{ A, B: b, C = 1 }`, with their offsets in the file. */
function listedNames(list: string, offset: number): EnvRef[] {
  const out: EnvRef[] = [];
  for (const m of list.matchAll(LIST_NAME)) {
    const name = m[2]!;
    out.push({ name, index: offset + (m.index ?? 0) + m[0].length - name.length });
  }
  return out;
}

/** Every environment variable a source file reads by name. */
function envReferences(file: ScannedFile): EnvRef[] {
  const text = file.content;
  const refs: EnvRef[] = [];
  for (const m of text.matchAll(MEMBER)) refs.push({ name: m[1]!, index: (m.index ?? 0) + m[0].length - m[1]!.length });
  for (const m of text.matchAll(BRACKET)) refs.push({ name: m[2]!, index: (m.index ?? 0) + m[0].indexOf(m[2]!, m[0].indexOf("[")) });
  for (const m of text.matchAll(DESTRUCTURE)) refs.push(...listedNames(m[1]!, (m.index ?? 0) + 1));
  for (const m of text.matchAll(SVELTE_STATIC)) refs.push(...listedNames(m[1]!, (m.index ?? 0) + m[0].indexOf("{") + 1));
  if (SVELTE_DYNAMIC.test(text)) {
    for (const m of text.matchAll(DYNAMIC_MEMBER)) refs.push({ name: m[1]!, index: (m.index ?? 0) + 4 });
  }
  if (/\.html?$/i.test(file.path)) {
    for (const m of text.matchAll(HTML_VAR)) refs.push({ name: m[1]!, index: (m.index ?? 0) + 1 });
  }
  return refs.filter((ref) => !inComment(text, ref.index)).sort((a, b) => a.index - b.index);
}

/** Files whose lines can be page markup, where `//` is page text, not a comment. */
const MARKUP_FILE = /\.(?:html?|vue|svelte|astro)$/i;
const JSX_FILE = /\.(?:jsx|tsx|js)$/i;

/**
 * The shipbelt-ignore comment for the line of `index`: `<!-- shipbelt-ignore -->` in page
 * markup (index.html, the template of a Vue, Svelte or Astro component) and
 * `{/* shipbelt-ignore *\/}` among JSX children, where `//` would show up on the page, and
 * `// shipbelt-ignore` in code, script blocks and Astro's frontmatter included. The
 * scanner accepts all three.
 */
function ignoreCommentAt(file: ScannedFile, index: number): string {
  const code = "// shipbelt-ignore";
  const markup = "<!-- shipbelt-ignore -->";
  const text = file.content;
  if (JSX_FILE.test(file.path)) return endsAmongJsxChildren(text, index) ? "{/* shipbelt-ignore */}" : code;
  if (!MARKUP_FILE.test(file.path)) return code;
  const lineEnd = text.indexOf("\n", index);
  // `<script>…</script>` on one line: the end of the line is markup.
  if (/<\/script\s*>/i.test(text.slice(index, lineEnd === -1 ? text.length : lineEnd))) return markup;
  const frontmatter = /\.astro$/i.test(file.path) ? /^\s*---\r?\n[\s\S]*?\r?\n---/.exec(text) : null;
  if (frontmatter && index < frontmatter[0].length) return code;
  const before = text.slice(0, index).toLowerCase();
  const opened = before.lastIndexOf("<script");
  const inScript = opened !== -1 && opened > before.lastIndexOf("</script") && before.indexOf(">", opened) !== -1;
  return inScript ? code : markup;
}

// ---------------------------------------------------------------------------
// Configs that publish variables without a public prefix
// ---------------------------------------------------------------------------

/**
 * Framework configs with a documented switch that copies server variables into browser
 * code: Vite's `define` and `envPrefix`, Next.js's `env`, Nuxt's `runtimeConfig.public`
 * and Expo's `extra` (app.config). Google AI Studio's Vite apps ship their Gemini key
 * this way, and no prefix rule sees it.
 */
const CONFIG_FILE = /(?:^|\/)(vite|next|nuxt|app)\.config\.[cm]?[jt]s$/;
const FRAMEWORK: Record<string, string> = { vite: "Vite", next: "Next.js", nuxt: "Nuxt", app: "Expo" };
/** An env read in a config value: `process.env.X`, `import.meta.env.X`, `env.X` (Vite's `loadEnv` result). */
const ENV_READ = /(?<![\w$.])(?:process\.env|import\.meta\.env|env)\s*(?:\??\.\s*([A-Za-z_]\w*)|\[\s*["'`]([A-Za-z_]\w*)["'`]\s*\])/;

interface Published {
  /** The variable whose value reaches the browser. */
  variable: string;
  /** Where the setting is, in the config file. */
  index: number;
  length: number;
  how: { en: string; pl: string };
}

interface Entry {
  key: string;
  keyIndex: number;
  value: string;
  valueIndex: number;
}

/** The config with comments blanked out (same length, so offsets stay valid); `https://` is not a comment. */
function withoutComments(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\/|(?<![:"'`\\])\/\/[^\n]*/g, (c) => c.replace(/[^\n]/g, " "));
}

/** Index just after the string literal that starts at `i`. */
function skipString(text: string, i: number): number {
  const q = text[i];
  let j = i + 1;
  while (j < text.length && text[j] !== q) j += text[j] === "\\" ? 2 : 1;
  return j + 1;
}

/** Top-level `key: value` entries of the object literal whose `{` is at `open` (shorthand `a` → `a: a`). */
function objectEntries(text: string, open: number): Entry[] {
  const entries: Entry[] = [];
  let depth = 0;
  let segment = open + 1;
  const add = (end: number) => {
    const raw = text.slice(segment, end);
    const m = /^(\s*)(?:(["'`])([^"'`]*)\2|([A-Za-z_$][\w$]*))\s*(:\s*)?/.exec(raw);
    if (m && (m[5] || /^\s*$/.test(raw.slice(m[0].length)))) {
      const key = m[3] ?? m[4]!;
      const keyIndex = segment + m[1]!.length;
      const valueIndex = segment + m[0].length;
      entries.push({ key, keyIndex, value: m[5] ? text.slice(valueIndex, end).trim() : key, valueIndex });
    }
    segment = end + 1;
  };
  for (let i = open; i < text.length; i++) {
    const c = text[i]!;
    if (c === '"' || c === "'" || c === "`") {
      i = skipString(text, i) - 1;
    } else if (c === "{" || c === "(" || c === "[") {
      depth++;
    } else if (c === "}" || c === ")" || c === "]") {
      depth--;
      if (depth === 0) {
        add(i);
        break;
      }
    } else if (c === "," && depth === 1) {
      add(i);
    }
  }
  return entries;
}

/** Entries of every object literal written as `<name>: { … }`. */
function objectsNamed(text: string, name: string): Entry[][] {
  const out: Entry[][] = [];
  for (const m of text.matchAll(new RegExp(String.raw`(?<![\w$.])${name}\s*:\s*\{`, "g"))) {
    out.push(objectEntries(text, (m.index ?? 0) + m[0].length - 1));
  }
  return out;
}

/** The env variable a value reads, if any. */
function envRead(value: string): string | undefined {
  const m = ENV_READ.exec(value);
  return m ? (m[1] ?? m[2]) : undefined;
}

/** `openaiApiKey` → `OPENAI_API_KEY`. */
export function snake(name: string): string {
  return name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/^_+|_+$/g, "").toUpperCase();
}

/** A value that is a secret in a known format: hardcoded-secret and supabase-secret-key report it. */
function holdsKnownSecret(value: string): boolean {
  return findProviderSecrets(value).length > 0 || findSupabaseSecrets(value).length > 0;
}

/**
 * The variable a config entry publishes, when it looks like a secret: the env variable its
 * value reads, or the entry's own name. Variables with a public prefix are left to the
 * prefix checks.
 */
function publishedVariable(entry: Entry, name = entry.key): string | undefined {
  if (holdsKnownSecret(entry.value)) return undefined;
  const read = envRead(entry.value);
  if (read && publicPrefixOf(read)) return undefined;
  if (read && looksSecretName(read)) return read;
  return looksSecretName(snake(name)) ? (read ?? snake(name)) : undefined;
}

/**
 * `name = loadEnv(mode, root, '')`: with an empty prefix list Vite's loadEnv returns every
 * variable of the .env files, not only the VITE_ ones.
 */
function loadsEverything(text: string, name: string): boolean {
  if (!/^[A-Za-z_][\w]*$/.test(name)) return false;
  const call = new RegExp(String.raw`(?<![\w$])${name}\s*=\s*loadEnv\(((?:[^()]|\([^()]*\))*)\)`).exec(text);
  return /^(?:""|''|``)$/.test(call?.[1]!.split(",")[2]?.trim() ?? "");
}

function viteConfig(text: string, envNames: string[]): Published[] {
  const out: Published[] = [];
  for (const entries of objectsNamed(text, "define")) {
    for (const entry of entries) {
      if (entry.key === "process.env" || entry.key === "import.meta.env") {
        const variable = envNames.find((n) => !publicPrefixOf(n) && looksSecretName(n));
        if (!variable || !loadsEverything(text, entry.value)) continue;
        out.push({
          variable,
          index: entry.keyIndex,
          length: entry.key.length,
          how: {
            en: `its \`define\` option puts every variable that \`loadEnv\` reads from your .env files, ${variable} included, in place of \`${entry.key}\` wherever your code uses it`,
            pl: `opcja \`define\` wstawia każdą zmienną, którą \`loadEnv\` wczytuje z plików .env, także ${variable}, w miejsce \`${entry.key}\` wszędzie, gdzie używa tego Twój kod`,
          },
        });
        continue;
      }
      if (!envRead(entry.value)) continue;
      const variable = publishedVariable(entry, entry.key.replace(/^(?:process\.env|import\.meta\.env)\./, ""));
      if (!variable) continue;
      out.push({
        variable,
        index: entry.keyIndex,
        length: entry.key.length,
        how: {
          en: `its \`define\` option puts the value in place of \`${entry.key}\` wherever your code uses that`,
          pl: `opcja \`define\` wstawia wartość w miejsce \`${entry.key}\` wszędzie, gdzie używa tego Twój kod`,
        },
      });
    }
  }
  // `envPrefix: ['VITE_', 'OPENAI_']` makes OPENAI_ variables as public as VITE_ ones.
  const prefixes = /(?<![\w$.])envPrefix\s*:\s*(\[[^\]]*\]|["'`][^"'`]*["'`])/.exec(text);
  if (prefixes) {
    for (const p of prefixes[1]!.matchAll(/["'`]([A-Za-z_][\w]*)["'`]/g)) {
      const prefix = p[1]!;
      if ((PUBLIC_ENV_PREFIXES as readonly string[]).includes(prefix)) continue;
      const variable = envNames.find((n) => n.startsWith(prefix) && looksSecretName(n));
      if (!variable) continue;
      out.push({
        variable,
        index: prefixes.index + prefixes[0].indexOf(p[0]),
        length: p[0].length,
        how: {
          en: `its \`envPrefix\` option makes every variable that starts with ${prefix} public, like the ones that start with VITE_`,
          pl: `opcja \`envPrefix\` sprawia, że każda zmienna zaczynająca się od ${prefix} jest publiczna, tak jak te zaczynające się od VITE_`,
        },
      });
    }
  }
  return out;
}

function nextConfig(text: string): Published[] {
  const out: Published[] = [];
  for (const entries of objectsNamed(text, "env")) {
    for (const entry of entries) {
      const variable = publishedVariable(entry);
      if (!variable) continue;
      const as = variable === entry.key ? "" : ` as ${entry.key}`;
      const asPl = variable === entry.key ? "" : ` jako ${entry.key}`;
      out.push({
        variable,
        index: entry.keyIndex,
        length: entry.key.length,
        how: {
          en: `it's listed under the \`env\` option${as}, and Next.js puts the values listed there into the JavaScript bundle wherever your code uses them`,
          pl: `jest wymieniona w opcji \`env\`${asPl}, a Next.js wstawia wymienione tam wartości do paczki JavaScript wszędzie, gdzie używa ich Twój kod`,
        },
      });
    }
  }
  return out;
}

function nuxtConfig(text: string): Published[] {
  const out: Published[] = [];
  for (const runtime of objectsNamed(text, "runtimeConfig")) {
    const pub = runtime.find((e) => e.key === "public" && e.value.startsWith("{"));
    if (!pub) continue;
    for (const entry of objectEntries(text, pub.valueIndex)) {
      // An empty default is filled at run time from NUXT_PUBLIC_<NAME>.
      const empty = /^(?:""|''|``|undefined)$/.test(entry.value);
      const named = `NUXT_PUBLIC_${snake(entry.key)}`;
      const variable = empty ? (looksSecretName(named) ? named : undefined) : envRead(entry.value) ? publishedVariable(entry) : undefined;
      if (!variable) continue;
      out.push({
        variable,
        index: entry.keyIndex,
        length: entry.key.length,
        how: {
          en: `it's passed to \`runtimeConfig.public.${entry.key}\`, and Nuxt sends everything under \`runtimeConfig.public\` to the browser`,
          pl: `trafia do \`runtimeConfig.public.${entry.key}\`, a Nuxt wysyła do przeglądarki wszystko, co jest w \`runtimeConfig.public\``,
        },
      });
    }
  }
  return out;
}

function expoConfig(text: string): Published[] {
  // app.config.ts is also Angular's name for its providers file; Expo's mentions Expo.
  if (!/\bexpo\b|ExpoConfig|ConfigContext/.test(text)) return [];
  const out: Published[] = [];
  for (const entries of objectsNamed(text, "extra")) {
    for (const entry of entries) {
      const variable = envRead(entry.value) ? publishedVariable(entry) : undefined;
      if (!variable) continue;
      out.push({
        variable,
        index: entry.keyIndex,
        length: entry.key.length,
        how: {
          en: `it's passed to \`extra.${entry.key}\`, and Expo builds \`extra\` into the app, where anyone who has the app can read it`,
          pl: `trafia do \`extra.${entry.key}\`, a Expo wbudowuje \`extra\` w aplikację, gdzie każdy, kto ją ma, może to odczytać`,
        },
      });
    }
  }
  return out;
}

/** What a framework config publishes; `envNames` are the variables of the .env files next to it. */
function publishedBy(file: ScannedFile, envNames: string[]): Published[] {
  const kind = CONFIG_FILE.exec(file.path)?.[1];
  const text = withoutComments(file.content);
  if (kind === "vite") return viteConfig(text, envNames);
  if (kind === "next") return nextConfig(text);
  if (kind === "nuxt") return nuxtConfig(text);
  if (kind === "app") return expoConfig(text);
  return [];
}

function dirOf(path: string): string {
  return path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "";
}

// ---------------------------------------------------------------------------
// The rule
// ---------------------------------------------------------------------------

/**
 * Secrets behind the env prefixes that frameworks copy into browser and mobile bundles
 * (`VITE_`, `NEXT_PUBLIC_`, `EXPO_PUBLIC_` …):
 * - in env files, a provider-format key in such a variable is critical, and a variable
 *   whose name says "secret" is a warning (its value, even an empty one in
 *   `.env.example`, is meant to be built into browser code);
 * - in browser or unknown source code, reading such a variable is a warning, once per
 *   variable, unless an env file already explained it;
 * - a framework config that copies a secret-looking variable into browser code without
 *   any prefix (Vite `define` and `envPrefix`, Next.js `env`, Nuxt `runtimeConfig.public`,
 *   Expo `extra`) is a warning.
 * Supabase secret keys are left to `supabase-secret-key`.
 */
export const publicEnvSecret: Rule = {
  id: RULE_ID,
  severity: "critical",
  summary: {
    title: {
      en: "Secret in a public environment variable",
      pl: "Sekret w publicznej zmiennej środowiskowej",
    },
    description: {
      en: "Finds secrets in environment variables that your framework copies into browser code. A key with a known format behind a public prefix such as VITE_, NEXT_PUBLIC_ or EXPO_PUBLIC_ is critical. Variables whose name only suggests a secret get a warning: in .env files, in code that reads them, and in build settings that publish them (Vite's define, Next.js's env, Nuxt's runtimeConfig.public, Expo's extra).",
      pl: "Wyszukuje sekrety w zmiennych środowiskowych, które framework kopiuje do kodu przeglądarki. Klucz w znanym formacie w zmiennej z publicznym prefiksem, np. VITE_, NEXT_PUBLIC_ albo EXPO_PUBLIC_, to problem krytyczny. Zmienne, których nazwa tylko wskazuje na sekret, dostają ostrzeżenie: w plikach .env, w kodzie, który je odczytuje, i w ustawieniach builda, które je publikują (define w Vite, env w Next.js, runtimeConfig.public w Nuxt, extra w Expo).",
    },
  },
  text: {
    title: {
      en: "Secret key in a public environment variable ({variable})",
      pl: "Klucz sekretny w publicznej zmiennej środowiskowej ({variable})",
    },
    what: {
      en: "{variable} in {file} holds your {provider}. Variables that start with {prefix} are public: when the app is built, your framework copies their values into the JavaScript your users download, wherever your code uses them. The prefix doesn't protect the key, it publishes it.{docs}",
      pl: "Zmienna {variable} w pliku {file} zawiera Twój {providerPl}. Zmienne zaczynające się od {prefix} są publiczne: podczas budowania aplikacji framework kopiuje ich wartości do kodu JavaScript, który pobierają użytkownicy, wszędzie tam, gdzie używa ich Twój kod. Prefiks nie chroni klucza, tylko go publikuje.{docsPl}",
    },
    impact: {
      en: "Anyone who opens your app can find the key in its code (in a web app, the browser's developer tools are enough) and {abuse}. Leaked keys are common in apps built with AI tools: in a 2025 scan of over 5,600 public apps, Escape found more than 400 exposed secrets.",
      pl: "Każdy, kto otworzy aplikację, może znaleźć klucz w jej kodzie (w aplikacji webowej wystarczą narzędzia deweloperskie przeglądarki) i {abusePl}. Wycieki kluczy w aplikacjach budowanych z AI zdarzają się często: w 2025 roku firma Escape przeskanowała ponad 5600 publicznych aplikacji i znalazła ponad 400 ujawnionych sekretów.",
    },
    fix: {
      en: [
        "Rename the variable so it has no public prefix, for example {suggested}: in {file}, in your other .env files and in your hosting provider's settings.",
        "Move the code that uses the key to the server: an API route, a serverless function or a Supabase Edge Function that reads {suggested}. Your frontend calls that code instead of the service, and the server code checks that the user is logged in.",
        "Rebuild and redeploy the app, so the old version with the key built in stops being served.",
      ],
      pl: [
        "Zmień nazwę zmiennej tak, żeby nie miała publicznego prefiksu, np. na {suggested}: w pliku {file}, w innych plikach .env i w ustawieniach hostingu.",
        "Przenieś kod, który używa klucza, na serwer: do endpointu API, funkcji serverless albo Supabase Edge Function, która odczytuje {suggested}. Frontend wywołuje ten kod zamiast samej usługi, a kod na serwerze sprawdza, czy użytkownik jest zalogowany.",
        "Zbuduj i wdróż aplikację ponownie, żeby stara wersja z wbudowanym kluczem przestała być serwowana.",
      ],
    },
    rotate: {
      en: "Treat this key as leaked: if any published version of your app was built with it, someone may have copied it already, and renaming the variable won't change that. Create a new key ({rotateWhere}), delete the old one, and put the new key only in the server-side variable.",
      pl: "Traktuj ten klucz jak wyciek: jeśli jakakolwiek opublikowana wersja aplikacji została zbudowana z tym kluczem, ktoś mógł go już skopiować, a zmiana nazwy zmiennej tego nie cofnie. Utwórz nowy klucz ({rotateWherePl}), usuń stary, a nowy wpisz tylko do zmiennej po stronie serwera.",
    },
    variants: {
      name: {
        title: {
          en: "Secret-looking variable with a public prefix ({variable})",
          pl: "Zmienna wyglądająca na sekret ma publiczny prefiks ({variable})",
        },
        what: {
          en: "{file} defines {variable}. Its name suggests a secret, such as an API key, token or password, but the {prefix} prefix tells your framework to copy its value into the JavaScript your users download, wherever your code uses it. That's true for any value it gets, including one filled in later from a template such as .env.example.{docs}",
          pl: "Plik {file} definiuje zmienną {variable}. Jej nazwa wskazuje na sekret, np. klucz API, token albo hasło, ale prefiks {prefix} sprawia, że framework kopiuje jej wartość do kodu JavaScript, który pobierają użytkownicy, wszędzie tam, gdzie używa jej Twój kod. Dotyczy to każdej wartości, którą dostanie, także wpisanej później na podstawie szablonu, np. .env.example.{docsPl}",
        },
        impact: {
          en: "If a real secret ends up in this variable, anyone who opens your app can copy it from the app's code and use it in your name and at your cost. shipbelt didn't recognise a known key format in the value, so it can't be sure: if the value is public by design (for example a publishable key), you can ignore this warning.",
          pl: "Jeśli w tej zmiennej znajdzie się prawdziwy sekret, każdy, kto otworzy aplikację, może go skopiować z jej kodu i używać w Twoim imieniu i na Twój koszt. shipbelt nie rozpoznał w wartości znanego formatu klucza, więc nie ma pewności: jeśli ta wartość jest z założenia publiczna (np. klucz publishable), możesz zignorować to ostrzeżenie.",
        },
        fix: {
          en: [
            "If {variable} holds a secret, rename it so it has no public prefix, for example {suggested}: in {file}, in your other .env files and in your hosting provider's settings.",
            "Move the code that uses it to the server: an API route, a serverless function or a Supabase Edge Function that reads {suggested}. Your frontend calls that code, and the server code checks that the user is logged in.",
            "Rebuild and redeploy the app.",
            "If the value really is public by design (for example a publishable key), add the line # shipbelt-ignore-next-line above it in {file} instead.",
          ],
          pl: [
            "Jeśli {variable} zawiera sekret, zmień jej nazwę tak, żeby nie miała publicznego prefiksu, np. na {suggested}: w pliku {file}, w innych plikach .env i w ustawieniach hostingu.",
            "Przenieś kod, który jej używa, na serwer: do endpointu API, funkcji serverless albo Supabase Edge Function, która odczytuje {suggested}. Frontend wywołuje ten kod, a kod na serwerze sprawdza, czy użytkownik jest zalogowany.",
            "Zbuduj i wdróż aplikację ponownie.",
            "Jeśli ta wartość naprawdę jest z założenia publiczna (np. klucz publishable), dodaj zamiast tego nad nią w pliku {file} linię # shipbelt-ignore-next-line.",
          ],
        },
        rotate: {
          en: "If this variable has ever held a real secret in a published version of your app, treat that secret as leaked: create a new one with the provider and delete the old one.",
          pl: "Jeśli ta zmienna zawierała kiedykolwiek prawdziwy sekret w opublikowanej wersji aplikacji, traktuj go jak wyciek: utwórz u dostawcy nowy i usuń stary.",
        },
      },
      code: {
        title: {
          en: "Code reads a secret-looking public variable ({variable})",
          pl: "Kod odczytuje publiczną zmienną wyglądającą na sekret ({variable})",
        },
        what: {
          en: "{file} reads {variable}. Its name suggests a secret, such as an API key, token or password, but the {prefix} prefix tells your framework to copy the variable's value into the JavaScript your users download, wherever browser code uses it. shipbelt didn't find the value itself, for example because it's set only in your hosting provider's or app builder's settings.{docs}",
          pl: "Plik {file} odczytuje zmienną {variable}. Jej nazwa wskazuje na sekret, np. klucz API, token albo hasło, ale prefiks {prefix} sprawia, że framework kopiuje jej wartość do kodu JavaScript, który pobierają użytkownicy, wszędzie tam, gdzie używa jej kod przeglądarki. shipbelt nie znalazł samej wartości, np. dlatego, że jest ustawiona tylko w ustawieniach hostingu albo kreatora aplikacji.{docsPl}",
        },
        impact: {
          en: "If the variable holds a real secret, anyone who opens your app can copy it from the app's code and use it in your name and at your cost. If it's public by design (for example a publishable key), you can ignore this warning.",
          pl: "Jeśli ta zmienna zawiera prawdziwy sekret, każdy, kto otworzy aplikację, może go skopiować z jej kodu i używać w Twoim imieniu i na Twój koszt. Jeśli jest z założenia publiczna (np. klucz publishable), możesz zignorować to ostrzeżenie.",
        },
        fix: {
          en: [
            "If {variable} holds a secret, rename it so it has no public prefix, for example {suggested}: in your .env files and in your hosting provider's or app builder's settings.",
            "Move the code in {file} that uses it to the server: an API route, a serverless function or a Supabase Edge Function that reads {suggested}. Your frontend calls that code, and the server code checks that the user is logged in.",
            "Rebuild and redeploy the app.",
            "If the value really is public by design (for example a publishable key), add the comment {ignoreComment} at the end of line {line} of {file} instead.",
          ],
          pl: [
            "Jeśli {variable} zawiera sekret, zmień jej nazwę tak, żeby nie miała publicznego prefiksu, np. na {suggested}: w plikach .env i w ustawieniach hostingu albo kreatora aplikacji.",
            "Przenieś kod z pliku {file}, który jej używa, na serwer: do endpointu API, funkcji serverless albo Supabase Edge Function, która odczytuje {suggested}. Frontend wywołuje ten kod, a kod na serwerze sprawdza, czy użytkownik jest zalogowany.",
            "Zbuduj i wdróż aplikację ponownie.",
            "Jeśli ta wartość naprawdę jest z założenia publiczna (np. klucz publishable), dodaj zamiast tego na końcu linii {line} pliku {file} komentarz {ignoreComment}.",
          ],
        },
        rotate: {
          en: "If this variable has ever held a real secret in a published version of your app, treat that secret as leaked: create a new one with the provider and delete the old one.",
          pl: "Jeśli ta zmienna zawierała kiedykolwiek prawdziwy sekret w opublikowanej wersji aplikacji, traktuj go jak wyciek: utwórz u dostawcy nowy i usuń stary.",
        },
      },
      config: {
        title: {
          en: "Config publishes a secret-looking variable ({variable})",
          pl: "Konfiguracja publikuje zmienną wyglądającą na sekret ({variable})",
        },
        what: {
          en: "{file} makes {framework} copy {variable} into the code your users download: {how}. The variable's name suggests a secret, such as an API key or token, and this setting publishes its value.",
          pl: "Plik {file} sprawia, że {framework} kopiuje zmienną {variable} do kodu, który pobierają użytkownicy: {howPl}. Nazwa zmiennej wskazuje na sekret, np. klucz API albo token, a to ustawienie publikuje jej wartość.",
        },
        impact: {
          en: "If the variable holds a real secret, anyone who opens your app can copy it from the app's code and use it in your name and at your cost. If it's public by design (for example a publishable key), you can ignore this warning.",
          pl: "Jeśli ta zmienna zawiera prawdziwy sekret, każdy, kto otworzy aplikację, może go skopiować z jej kodu i używać w Twoim imieniu i na Twój koszt. Jeśli jest z założenia publiczna (np. klucz publishable), możesz zignorować to ostrzeżenie.",
        },
        fix: {
          en: [
            "If {variable} holds a secret, change this setting in {file} so it no longer copies {variable} into browser code.",
            "Move the code that uses the secret to the server: an API route, a serverless function or a Supabase Edge Function that reads it from a server-only environment variable. Your frontend calls that code, and the server code checks that the user is logged in.",
            "Rebuild and redeploy the app.",
            "If the value really is public by design (for example a publishable key), add the comment // shipbelt-ignore at the end of line {line} of {file} instead.",
          ],
          pl: [
            "Jeśli {variable} zawiera sekret, zmień to ustawienie w pliku {file} tak, żeby nie kopiowało już {variable} do kodu przeglądarki.",
            "Przenieś kod, który używa sekretu, na serwer: do endpointu API, funkcji serverless albo Supabase Edge Function, która odczytuje go ze zmiennej środowiskowej dostępnej tylko na serwerze. Frontend wywołuje ten kod, a kod na serwerze sprawdza, czy użytkownik jest zalogowany.",
            "Zbuduj i wdróż aplikację ponownie.",
            "Jeśli ta wartość naprawdę jest z założenia publiczna (np. klucz publishable), dodaj zamiast tego na końcu linii {line} pliku {file} komentarz // shipbelt-ignore.",
          ],
        },
        rotate: {
          en: "If this variable has ever held a real secret in a published version of your app, treat that secret as leaked: create a new one with the provider and delete the old one.",
          pl: "Jeśli ta zmienna zawierała kiedykolwiek prawdziwy sekret w opublikowanej wersji aplikacji, traktuj go jak wyciek: utwórz u dostawcy nowy i usuń stary.",
        },
      },
    },
  },
  prompts: {
    generic: {
      en: "My {provider} is stored in the environment variable {variable} ({file}). The {prefix} prefix makes my framework copy its value into the JavaScript sent to the browser, so every visitor can read the key. Rename the variable to {suggested} (no public prefix) in every .env file and in all code that reads it. Move every call that needs the key to server-side code (an API route, a serverless function or a Supabase Edge Function) that reads {suggested} from the server environment, and make the frontend call that code instead; there, check that the user is logged in. Never print the key, not even partly. List every file you changed, and remind me to set {suggested} in my hosting provider's settings, to redeploy, and to replace the old key with a new one.",
      pl: "Mój {providerPl} jest zapisany w zmiennej środowiskowej {variable} ({file}). Prefiks {prefix} sprawia, że framework kopiuje jej wartość do kodu JavaScript wysyłanego do przeglądarki, więc każdy odwiedzający może odczytać klucz. Zmień nazwę zmiennej na {suggested} (bez publicznego prefiksu) we wszystkich plikach .env i w całym kodzie, który ją odczytuje. Każde wywołanie, które potrzebuje klucza, przenieś do kodu po stronie serwera (endpoint API, funkcja serverless albo Supabase Edge Function), który odczytuje {suggested} ze zmiennych serwera, a frontend niech wywołuje ten kod; sprawdzaj tam, czy użytkownik jest zalogowany. Nigdy nie wypisuj klucza, nawet części. Wymień wszystkie zmienione pliki i przypomnij mi, żeby ustawić {suggested} w ustawieniach hostingu, wdrożyć aplikację ponownie i wymienić stary klucz na nowy.",
    },
    builder: {
      en: "Security fix: my {provider} is in the environment variable {variable}. Variables that start with {prefix} are built into the frontend, so every visitor can read the key. Create a backend function (for example a Supabase Edge Function) that does the work that needs this key, reads it from the project's secrets as {suggested}, and checks that the user is logged in. Make the frontend call that function and remove every use of {variable} from the frontend. Don't copy the old key anywhere: I'll create a new one and add it to the secrets. Don't show me the key. Then tell me what you changed.",
      pl: "Poprawka bezpieczeństwa: mój {providerPl} jest w zmiennej środowiskowej {variable}. Zmienne zaczynające się od {prefix} są wbudowywane we frontend, więc każdy odwiedzający może odczytać klucz. Utwórz funkcję backendową (np. Supabase Edge Function), która wykona to, do czego potrzebny jest ten klucz, odczyta go z sekretów projektu jako {suggested} i sprawdzi, czy użytkownik jest zalogowany. Niech frontend wywołuje tę funkcję, a z frontendu usuń wszystkie użycia {variable}. Nie kopiuj nigdzie starego klucza: utworzę nowy i dodam go do sekretów. Nie pokazuj mi klucza. Potem napisz, co zmieniłeś.",
    },
    agent: {
      en: "Fix a critical security issue: {file}:{line} sets {variable} to my {provider}, and the {prefix} prefix inlines the value into the client bundle. 1) Find every use of {variable} with a command that prints only file names (e.g. grep -rl {variable} . --exclude-dir=node_modules), and never print the contents of .env files. 2) Move each call that needs the key to server-side code (an API route, a server action, a serverless function or a Supabase Edge Function) that reads a server-only variable {suggested}; client code calls that endpoint, and the endpoint checks the user's session. 3) Rename the variable to {suggested} in every .env file without printing its value, and add {suggested} with an empty value to .env.example. 4) Check that .env files are in .gitignore. 5) Rebuild and search the build output for {keyPrefix} with grep -rl to confirm the key is gone. Do not print the key. Remind me to set {suggested} in my hosting provider's settings and to replace the key ({rotateWhere}).",
      pl: "Napraw krytyczny problem bezpieczeństwa: {file}:{line} ustawia {variable} na mój {providerPl}, a prefiks {prefix} wkleja tę wartość do paczki dla przeglądarki. 1) Znajdź wszystkie użycia {variable} poleceniem, które wypisuje tylko nazwy plików (np. grep -rl {variable} . --exclude-dir=node_modules), i nigdy nie wypisuj zawartości plików .env. 2) Każde wywołanie, które potrzebuje klucza, przenieś do kodu serwera (endpoint API, server action, funkcja serverless albo Supabase Edge Function), który odczytuje zmienną {suggested} dostępną tylko na serwerze; kod klienta wywołuje ten endpoint, a endpoint sprawdza sesję użytkownika. 3) Zmień nazwę zmiennej na {suggested} we wszystkich plikach .env, nie wypisując jej wartości, i dopisz {suggested} z pustą wartością do .env.example. 4) Sprawdź, czy pliki .env są w .gitignore. 5) Zbuduj aplikację ponownie i przeszukaj wynik builda pod kątem {keyPrefix} poleceniem grep -rl, żeby potwierdzić, że klucza już nie ma. Nie wypisuj klucza. Przypomnij mi, żeby ustawić {suggested} w ustawieniach hostingu i wymienić klucz ({rotateWherePl}).",
    },
  },
  promptVariants: {
    name: {
      generic: {
        en: "The environment variable {variable} in {file} has a name that suggests a secret, but the {prefix} prefix makes my framework copy its value into the JavaScript sent to the browser. Find out what it holds and what uses it. If it's public by design (for example a publishable key), change nothing and explain why. If it's a secret, rename it to {suggested} (no public prefix) in every .env file and in all code that reads it, and move that code to the server (an API route, a serverless function or a Supabase Edge Function) that the frontend calls and that checks the user is logged in. Never print the variable's value. List every file you changed.",
        pl: "Zmienna środowiskowa {variable} w pliku {file} ma nazwę, która wskazuje na sekret, ale prefiks {prefix} sprawia, że framework kopiuje jej wartość do kodu JavaScript wysyłanego do przeglądarki. Sprawdź, co zawiera i co jej używa. Jeśli jest z założenia publiczna (np. klucz publishable), niczego nie zmieniaj i wyjaśnij dlaczego. Jeśli to sekret, zmień jej nazwę na {suggested} (bez publicznego prefiksu) we wszystkich plikach .env i w całym kodzie, który ją odczytuje, a ten kod przenieś na serwer (endpoint API, funkcja serverless albo Supabase Edge Function), który frontend wywołuje i który sprawdza, czy użytkownik jest zalogowany. Nigdy nie wypisuj wartości zmiennej. Wymień wszystkie zmienione pliki.",
      },
      builder: {
        en: "Security check: the environment variable {variable} looks like it holds a secret, but variables that start with {prefix} are built into the frontend, where every visitor can read them. If it's a secret, create a backend function (for example a Supabase Edge Function) that does the work that needs it, reads it from the project's secrets as {suggested} and checks that the user is logged in, and make the frontend call that function instead. If it's public by design, change nothing and tell me why. Don't show me the value. Then tell me what you changed.",
        pl: "Sprawdzenie bezpieczeństwa: zmienna środowiskowa {variable} wygląda, jakby zawierała sekret, ale zmienne zaczynające się od {prefix} są wbudowywane we frontend, gdzie każdy odwiedzający może je odczytać. Jeśli to sekret, utwórz funkcję backendową (np. Supabase Edge Function), która wykona to, do czego jest potrzebna, odczyta ją z sekretów projektu jako {suggested} i sprawdzi, czy użytkownik jest zalogowany, a frontend niech wywołuje tę funkcję. Jeśli jest z założenia publiczna, niczego nie zmieniaj i napisz mi dlaczego. Nie pokazuj mi wartości. Potem napisz, co zmieniłeś.",
      },
      agent: {
        en: "{file}:{line} defines {variable}: the name suggests a secret, and the {prefix} prefix inlines its value into the client bundle. 1) Find every use with a command that prints only file names (e.g. grep -rl {variable} . --exclude-dir=node_modules). 2) Work out whether it's a secret without printing its value or the contents of .env files. If it's public by design, stop and tell me why. 3) Otherwise move each use into server-side code (an API route, a server action, a serverless function or a Supabase Edge Function) that the client calls and that checks the user's session, and rename the variable to {suggested} in every .env file and in .env.example. 4) Check that .env files are in .gitignore. Do not print the variable's value. Remind me to update my hosting provider's settings, redeploy, and replace the secret if a real one was ever deployed.",
        pl: "{file}:{line} definiuje {variable}: nazwa wskazuje na sekret, a prefiks {prefix} wkleja wartość do paczki dla przeglądarki. 1) Znajdź wszystkie użycia poleceniem, które wypisuje tylko nazwy plików (np. grep -rl {variable} . --exclude-dir=node_modules). 2) Ustal, czy to sekret, nie wypisując jego wartości ani zawartości plików .env. Jeśli jest z założenia publiczna, przerwij i napisz mi dlaczego. 3) W przeciwnym razie przenieś każde użycie do kodu serwera (endpoint API, server action, funkcja serverless albo Supabase Edge Function), który klient wywołuje i który sprawdza sesję użytkownika, i zmień nazwę zmiennej na {suggested} we wszystkich plikach .env i w .env.example. 4) Sprawdź, czy pliki .env są w .gitignore. Nie wypisuj wartości zmiennej. Przypomnij mi, żeby zaktualizować ustawienia hostingu, wdrożyć aplikację ponownie i wymienić sekret, jeśli prawdziwy kiedykolwiek trafił na produkcję.",
      },
    },
    code: {
      generic: {
        en: "{file} (line {line}) reads the environment variable {variable}. Its name suggests a secret, but the {prefix} prefix makes my framework copy its value into the JavaScript sent to the browser. Find out what it holds. If it's public by design (for example a publishable key), change nothing and explain why. If it's a secret, rename it to {suggested} (no public prefix), and move every piece of code that uses it to the server (an API route, a serverless function or a Supabase Edge Function) that the frontend calls and that checks the user is logged in. Never print the variable's value. List every file you changed, and remind me to rename the variable in my hosting provider's settings too.",
        pl: "Plik {file} (linia {line}) odczytuje zmienną środowiskową {variable}. Jej nazwa wskazuje na sekret, ale prefiks {prefix} sprawia, że framework kopiuje jej wartość do kodu JavaScript wysyłanego do przeglądarki. Sprawdź, co zawiera. Jeśli jest z założenia publiczna (np. klucz publishable), niczego nie zmieniaj i wyjaśnij dlaczego. Jeśli to sekret, zmień jej nazwę na {suggested} (bez publicznego prefiksu), a cały kod, który jej używa, przenieś na serwer (endpoint API, funkcja serverless albo Supabase Edge Function), który frontend wywołuje i który sprawdza, czy użytkownik jest zalogowany. Nigdy nie wypisuj wartości zmiennej. Wymień wszystkie zmienione pliki i przypomnij mi, żeby zmienić nazwę zmiennej także w ustawieniach hostingu.",
      },
      builder: {
        en: "Security check: the frontend reads the environment variable {variable}, which looks like it holds a secret. Variables that start with {prefix} are built into the frontend, where every visitor can read them. If it's a secret, create a backend function (for example a Supabase Edge Function) that does the work that needs it, reads it from the project's secrets as {suggested} and checks that the user is logged in, and make the frontend call that function instead. If it's public by design, change nothing and tell me why. Don't show me the value. Then tell me what you changed.",
        pl: "Sprawdzenie bezpieczeństwa: frontend odczytuje zmienną środowiskową {variable}, która wygląda, jakby zawierała sekret. Zmienne zaczynające się od {prefix} są wbudowywane we frontend, gdzie każdy odwiedzający może je odczytać. Jeśli to sekret, utwórz funkcję backendową (np. Supabase Edge Function), która wykona to, do czego jest potrzebna, odczyta ją z sekretów projektu jako {suggested} i sprawdzi, czy użytkownik jest zalogowany, a frontend niech wywołuje tę funkcję. Jeśli jest z założenia publiczna, niczego nie zmieniaj i napisz mi dlaczego. Nie pokazuj mi wartości. Potem napisz, co zmieniłeś.",
      },
      agent: {
        en: "{file}:{line} reads {variable}: the name suggests a secret, and the {prefix} prefix inlines its value into the client bundle. 1) Find every use with a command that prints only file names (e.g. grep -rl {variable} . --exclude-dir=node_modules). 2) Work out whether it's a secret without printing its value or the contents of .env files. If it's public by design, stop and tell me why. 3) Otherwise move each use into server-side code (an API route, a server action, a serverless function or a Supabase Edge Function) that the client calls and that checks the user's session, rename the variable to {suggested} in every .env file and in .env.example, and check that .env files are in .gitignore. Do not print the variable's value. Remind me to rename it in my hosting provider's settings, redeploy, and replace the secret if a real one was ever deployed.",
        pl: "{file}:{line} odczytuje {variable}: nazwa wskazuje na sekret, a prefiks {prefix} wkleja wartość do paczki dla przeglądarki. 1) Znajdź wszystkie użycia poleceniem, które wypisuje tylko nazwy plików (np. grep -rl {variable} . --exclude-dir=node_modules). 2) Ustal, czy to sekret, nie wypisując jego wartości ani zawartości plików .env. Jeśli jest z założenia publiczna, przerwij i napisz mi dlaczego. 3) W przeciwnym razie przenieś każde użycie do kodu serwera (endpoint API, server action, funkcja serverless albo Supabase Edge Function), który klient wywołuje i który sprawdza sesję użytkownika, zmień nazwę zmiennej na {suggested} we wszystkich plikach .env i w .env.example i sprawdź, czy pliki .env są w .gitignore. Nie wypisuj wartości zmiennej. Przypomnij mi, żeby zmienić jej nazwę w ustawieniach hostingu, wdrożyć aplikację ponownie i wymienić sekret, jeśli prawdziwy kiedykolwiek trafił na produkcję.",
      },
    },
    config: {
      generic: {
        en: "{file} (line {line}) makes {framework} copy the environment variable {variable} into the JavaScript sent to the browser. Its name suggests a secret. Find out what it holds. If it's public by design (for example a publishable key), change nothing and explain why. If it's a secret, change that setting so {variable} stays on the server, and move every piece of code that uses it to the server (an API route, a serverless function or a Supabase Edge Function) that the frontend calls and that checks the user is logged in. Never print the variable's value. List every file you changed.",
        pl: "Plik {file} (linia {line}) sprawia, że {framework} kopiuje zmienną środowiskową {variable} do kodu JavaScript wysyłanego do przeglądarki. Jej nazwa wskazuje na sekret. Sprawdź, co zawiera. Jeśli jest z założenia publiczna (np. klucz publishable), niczego nie zmieniaj i wyjaśnij dlaczego. Jeśli to sekret, zmień to ustawienie tak, żeby {variable} została na serwerze, a cały kod, który jej używa, przenieś na serwer (endpoint API, funkcja serverless albo Supabase Edge Function), który frontend wywołuje i który sprawdza, czy użytkownik jest zalogowany. Nigdy nie wypisuj wartości zmiennej. Wymień wszystkie zmienione pliki.",
      },
      builder: {
        en: "Security check: the project's {framework} settings copy the environment variable {variable}, which looks like it holds a secret, into the frontend, where every visitor can read it. If it's a secret, stop copying it into the frontend, create a backend function (for example a Supabase Edge Function) that does the work that needs it, reads it from the project's secrets and checks that the user is logged in, and make the frontend call that function instead. If it's public by design, change nothing and tell me why. Don't show me the value. Then tell me what you changed.",
        pl: "Sprawdzenie bezpieczeństwa: ustawienia {framework} w projekcie kopiują do frontendu zmienną środowiskową {variable}, która wygląda, jakby zawierała sekret, a we frontendzie każdy odwiedzający może ją odczytać. Jeśli to sekret, przestań kopiować ją do frontendu, utwórz funkcję backendową (np. Supabase Edge Function), która wykona to, do czego jest potrzebna, odczyta ją z sekretów projektu i sprawdzi, czy użytkownik jest zalogowany, a frontend niech wywołuje tę funkcję. Jeśli jest z założenia publiczna, niczego nie zmieniaj i napisz mi dlaczego. Nie pokazuj mi wartości. Potem napisz, co zmieniłeś.",
      },
      agent: {
        en: "{file}:{line} makes {framework} copy {variable} into the client bundle, and the name suggests a secret. 1) Find every use with a command that prints only file names (e.g. grep -rl {variable} . --exclude-dir=node_modules). 2) Work out whether it's a secret without printing its value or the contents of .env files. If it's public by design, stop and tell me why. 3) Otherwise change the setting in {file} so the value stays on the server, move each use into server-side code (an API route, a server action, a serverless function or a Supabase Edge Function) that the client calls and that checks the user's session, and check that .env files are in .gitignore. Do not print the variable's value. Remind me to redeploy and to replace the secret if a real one was ever deployed.",
        pl: "{file}:{line} sprawia, że {framework} kopiuje {variable} do paczki dla przeglądarki, a nazwa wskazuje na sekret. 1) Znajdź wszystkie użycia poleceniem, które wypisuje tylko nazwy plików (np. grep -rl {variable} . --exclude-dir=node_modules). 2) Ustal, czy to sekret, nie wypisując jego wartości ani zawartości plików .env. Jeśli jest z założenia publiczna, przerwij i napisz mi dlaczego. 3) W przeciwnym razie zmień ustawienie w pliku {file} tak, żeby wartość została na serwerze, przenieś każde użycie do kodu serwera (endpoint API, server action, funkcja serverless albo Supabase Edge Function), który klient wywołuje i który sprawdza sesję użytkownika, i sprawdź, czy pliki .env są w .gitignore. Nie wypisuj wartości zmiennej. Przypomnij mi, żeby wdrożyć aplikację ponownie i wymienić sekret, jeśli prawdziwy kiedykolwiek trafił na produkcję.",
      },
    },
  },
  references: [
    { label: "Vite: Env variables and modes", url: "https://vite.dev/guide/env-and-mode" },
    { label: "Next.js: Environment variables", url: "https://nextjs.org/docs/app/guides/environment-variables" },
    { label: "Expo: Environment variables", url: "https://docs.expo.dev/guides/environment-variables/" },
    { label: "Create React App: Adding custom environment variables", url: "https://create-react-app.dev/docs/adding-custom-environment-variables/" },
    { label: "Vite: define", url: "https://vite.dev/config/shared-options#define" },
    { label: "Next.js: env in next.config.js", url: "https://nextjs.org/docs/app/api-reference/config/next-config-js/env" },
    { label: "Nuxt: Runtime config", url: "https://nuxt.com/docs/guide/going-further/runtime-config" },
    { label: "OpenAI: Best practices for API key safety", url: "https://help.openai.com/en/articles/5112595-best-practices-for-api-key-safety" },
    { label: "Escape: vulnerabilities in 5,600+ vibecoded apps (2025)", url: "https://escape.tech/blog/methodology-how-we-discovered-vulnerabilities-apps-built-with-vibe-coding/" },
  ],
  check(ctx) {
    const out: Finding[] = [];
    /** Public variables an env file already explains: their code references add nothing. */
    const handled = new Set<string>();
    /** Variables with a provider key in some env file. */
    const leaked = new Set<string>();
    /** One name warning per variable, from a real env file rather than a template when both have it. */
    const named = new Map<string, { file: ScannedFile; entry: EnvEntry; prefix: string }>();
    /** Variable names of the real (non-template) env files, per folder: what Vite's loadEnv reads there. */
    const envNames = new Map<string, string[]>();

    for (const file of ctx.files) {
      if (file.kind !== "env") continue;
      const entries = parseEnv(file.content);
      if (!isEnvTemplate(file.path)) {
        const dir = dirOf(file.path);
        envNames.set(dir, [...(envNames.get(dir) ?? []), ...entries.map((e) => e.name)]);
      }
      for (const entry of entries) {
        const prefix = publicPrefixOf(entry.name);
        if (!prefix) continue;
        if (findSupabaseSecrets(entry.value).length > 0) {
          // Reported by supabase-secret-key.
          handled.add(entry.name);
          continue;
        }
        const secrets = providerSecretsIn(entry);
        if (secrets.length > 0) {
          handled.add(entry.name);
          leaked.add(entry.name);
          for (const secret of secrets) {
            out.push(
              ctx.findingAt(file, entry.index + secret.index, {
                ruleId: RULE_ID,
                severity: "critical",
                length: secret.value.length,
                maskValue: secret.value,
                vars: { ...secretVars(secret), ...variableVars(entry.name, prefix) },
              }),
            );
          }
          continue;
        }
        if (!looksSecretName(entry.name)) continue;
        handled.add(entry.name);
        if (publicValue(entry.name, entry.value)) continue;
        const previous = named.get(entry.name);
        if (!previous || (isEnvTemplate(previous.file.path) && !isEnvTemplate(file.path))) {
          named.set(entry.name, { file, entry, prefix });
        }
      }
    }

    for (const [name, { file, entry, prefix }] of named) {
      if (leaked.has(name)) continue;
      out.push(
        ctx.findingAt(file, entry.nameIndex, {
          ruleId: RULE_ID,
          severity: "warning",
          variant: "name",
          length: entry.name.length,
          ...(entry.value.length >= 4 ? { maskValue: entry.value } : {}),
          vars: variableVars(name, prefix),
        }),
      );
    }

    // Framework configs that copy variables without a public prefix into browser code.
    for (const file of ctx.files) {
      if (file.kind === "env" || !CONFIG_FILE.test(file.path) || isTestFile(file.path)) continue;
      const reported = new Set<string>();
      for (const published of publishedBy(file, envNames.get(dirOf(file.path)) ?? [])) {
        if (handled.has(published.variable) || reported.has(published.variable)) continue;
        reported.add(published.variable);
        out.push(
          ctx.findingAt(file, published.index, {
            ruleId: RULE_ID,
            severity: "warning",
            variant: "config",
            length: published.length,
            vars: {
              variable: published.variable,
              framework: FRAMEWORK[CONFIG_FILE.exec(file.path)![1]!]!,
              how: published.how.en,
              howPl: published.how.pl,
            },
          }),
        );
      }
    }

    // First reference per variable, preferring code that surely runs in the browser.
    const refs = new Map<string, { file: ScannedFile; ref: EnvRef; prefix: string }>();
    for (const file of ctx.files) {
      if (file.kind !== "client" && file.kind !== "unknown") continue;
      if (!CODE_FILE.test(file.path) || DECLARATION.test(file.path) || isTestFile(file.path)) continue;
      for (const ref of envReferences(file)) {
        const prefix = publicPrefixOf(ref.name);
        if (!prefix || handled.has(ref.name) || !looksSecretName(ref.name)) continue;
        // `createClient(import.meta.env.VITE_SUPABASE_DB_URL, …)`: a Supabase project URL, not a database password.
        if (DB_URL_NAME.test(ref.name) && lineAt(file.content, ref.index).includes("createClient(")) continue;
        const previous = refs.get(ref.name);
        if (!previous || (previous.file.kind !== "client" && file.kind === "client")) refs.set(ref.name, { file, ref, prefix });
      }
    }
    for (const { file, ref, prefix } of refs.values()) {
      out.push(
        ctx.findingAt(file, ref.index, {
          ruleId: RULE_ID,
          severity: "warning",
          variant: "code",
          length: ref.name.length,
          vars: { ...variableVars(ref.name, prefix), ignoreComment: ignoreCommentAt(file, ref.index) },
        }),
      );
    }
    return out;
  },
};

function lineAt(content: string, index: number): string {
  const start = content.lastIndexOf("\n", index - 1) + 1;
  const end = content.indexOf("\n", index);
  return content.slice(start, end === -1 ? content.length : end);
}
