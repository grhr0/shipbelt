import { extension, isTestFile } from "../classify.js";
import { publicPrefixOf } from "../env.js";
import { findProviderSecrets, isPlaceholder, PROVIDERS, sensitiveSpans } from "../secrets.js";
import type { Finding, Rule, ScanContext, ScannedFile } from "../types.js";
import { snake } from "./public-env-secret.js";

const RULE_ID = "llm-key-in-browser";

/* ------------------------------------------------------------------------------------------------
 * A small JavaScript lexer. It only answers one question: is a character part of the code, or is it
 * inside a string, a comment or a regular expression? That keeps documentation, commented-out code
 * and the SDKs' own error messages (which quote `dangerouslyAllowBrowser: true`) from being flagged.
 * Strings and regular expressions end at a line break, so a misread (JSX text, an apostrophe in
 * HTML) only affects the rest of one line.
 * --------------------------------------------------------------------------------------------- */

const CODE = 0;
const STRING = 1;
const COMMENT = 2;
const REGEX = 3;

/** After these words a `/` starts a regular expression, not a division. */
const BEFORE_REGEX = new Set(["return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await"]);

function isWordChar(c: string): boolean {
  return /[A-Za-z0-9_$]/.test(c) || c.charCodeAt(0) > 127;
}

/** State (CODE, STRING, COMMENT, REGEX) of every character. Opening quotes count as code. */
function lexStates(text: string): Uint8Array {
  const n = text.length;
  const st = new Uint8Array(n);
  /** Brace depth at which each open `${` of a template literal started. */
  const templates: number[] = [];
  let depth = 0;
  let regexAllowed = true;

  /** Scan template-literal text from `from`; return where code resumes. */
  const template = (from: number): number => {
    let j = from;
    while (j < n) {
      const c = text[j];
      if (c === "\\") {
        j += 2;
        continue;
      }
      if (c === "`") {
        st.fill(STRING, from, j + 1);
        regexAllowed = false;
        return j + 1;
      }
      if (c === "$" && text[j + 1] === "{") {
        st.fill(STRING, from, j + 2);
        templates.push(depth);
        regexAllowed = true;
        return j + 2;
      }
      j++;
    }
    st.fill(STRING, from, n);
    return n;
  };

  let i = 0;
  while (i < n) {
    const c = text[i]!;
    if (c === "/") {
      const d = text[i + 1];
      if (d === "/") {
        const end = text.indexOf("\n", i);
        const e = end === -1 ? n : end;
        st.fill(COMMENT, i, e);
        i = e;
        continue;
      }
      if (d === "*") {
        const end = text.indexOf("*/", i + 2);
        const e = end === -1 ? n : end + 2;
        st.fill(COMMENT, i, e);
        i = e;
        continue;
      }
      if (regexAllowed) {
        let j = i + 1;
        let inClass = false;
        while (j < n) {
          const ch = text[j];
          if (ch === "\\") {
            j += 2;
            continue;
          }
          if (ch === "\n") break;
          if (inClass) {
            if (ch === "]") inClass = false;
          } else if (ch === "[") {
            inClass = true;
          } else if (ch === "/") {
            j++;
            break;
          }
          j++;
        }
        while (j < n && /[a-z]/i.test(text[j]!)) j++;
        st.fill(REGEX, i, Math.min(j, n));
        i = j;
        regexAllowed = false;
        continue;
      }
      regexAllowed = true;
      i++;
      continue;
    }
    if (c === '"' || c === "'") {
      let j = i + 1;
      while (j < n) {
        const ch = text[j];
        if (ch === "\\") {
          j += 2;
          continue;
        }
        if (ch === c) {
          j++;
          break;
        }
        if (ch === "\n") break;
        j++;
      }
      st.fill(STRING, i + 1, Math.min(j, n));
      i = j;
      regexAllowed = false;
      continue;
    }
    if (c === "`") {
      i = template(i + 1);
      continue;
    }
    if (c === "{") {
      depth++;
      regexAllowed = true;
      i++;
      continue;
    }
    if (c === "}") {
      if (templates.length > 0 && templates[templates.length - 1] === depth) {
        templates.pop();
        st[i] = STRING;
        i = template(i + 1);
        continue;
      }
      depth = Math.max(0, depth - 1);
      regexAllowed = true;
      i++;
      continue;
    }
    if (isWordChar(c)) {
      let j = i + 1;
      while (j < n && isWordChar(text[j]!)) j++;
      regexAllowed = BEFORE_REGEX.has(text.slice(i, j));
      i = j;
      continue;
    }
    if (c === ")" || c === "]") regexAllowed = false;
    else if (!/\s/.test(c)) regexAllowed = true;
    i++;
  }
  return st;
}

/** The last code character before `index`, skipping whitespace and comments. */
function previousCodeChar(text: string, st: Uint8Array, index: number): string {
  for (let i = index - 1; i >= 0; i--) {
    if (st[i] === COMMENT) continue;
    const c = text[i]!;
    if (/\s/.test(c)) continue;
    return c;
  }
  return "";
}

/** `text` between `from` and `to` with comments blanked out. */
function codeSlice(text: string, st: Uint8Array, from: number, to: number): string {
  let out = "";
  for (let i = from; i < to; i++) out += st[i] === COMMENT ? " " : text[i];
  return out;
}

/** Start and end (exclusive) of the object literal that contains `index`. */
function enclosingObject(text: string, st: Uint8Array, index: number): [number, number] | null {
  let depth = 0;
  let start = -1;
  for (let i = index - 1; i >= Math.max(0, index - 4000); i--) {
    if (st[i] !== CODE) continue;
    const c = text[i];
    if (c === "}" || c === ")" || c === "]") depth++;
    else if (c === "{" || c === "(" || c === "[") {
      if (depth === 0) {
        if (c === "{") start = i;
        break;
      }
      depth--;
    }
  }
  if (start === -1) return null;
  depth = 0;
  for (let i = start; i < Math.min(text.length, start + 8000); i++) {
    if (st[i] !== CODE) continue;
    const c = text[i];
    if (c === "{" || c === "(" || c === "[") depth++;
    else if (c === "}" || c === ")" || c === "]") {
      depth--;
      if (depth === 0) return [start, i + 1];
    }
  }
  return null;
}

/** Top-level properties of an object literal: name → value as written (shorthand `apiKey` → "apiKey"). */
function objectProps(text: string, st: Uint8Array, start: number, end: number): Map<string, string> {
  const segments: [number, number][] = [];
  let depth = 0;
  let segStart = start + 1;
  for (let i = start + 1; i < end - 1; i++) {
    if (st[i] !== CODE) continue;
    const c = text[i];
    if (c === "{" || c === "(" || c === "[") depth++;
    else if (c === "}" || c === ")" || c === "]") depth--;
    else if (c === "," && depth === 0) {
      segments.push([segStart, i]);
      segStart = i + 1;
    }
  }
  segments.push([segStart, end - 1]);
  const props = new Map<string, string>();
  for (const [a, b] of segments) {
    const m = /^\s*(["']?)([A-Za-z_$][\w$]*)\1\s*(?::([\s\S]*))?$/.exec(codeSlice(text, st, a, b));
    if (m) props.set(m[2]!, m[3] === undefined ? m[2]! : m[3].trim());
  }
  return props;
}

/* ------------------------------------------------------------------------------------------------
 * Providers
 * --------------------------------------------------------------------------------------------- */

const NAMES: Record<string, string> = {
  openai: "OpenAI",
  anthropic: "Anthropic",
  gemini: "Google Gemini",
  groq: "Groq",
  openrouter: "OpenRouter",
  mistral: "Mistral AI",
  deepseek: "DeepSeek",
  xai: "xAI",
  perplexity: "Perplexity",
  azure: "Azure OpenAI",
};

/** {provider} and {providerPl} (Polish genitive), {rotateWhere} and {rotateWherePl}. */
function llmVars(id: string | undefined): Record<string, string> {
  const name = id ? NAMES[id] : undefined;
  if (!name) {
    return { provider: "AI", providerPl: "dostawcy AI", rotateWhere: "your AI provider's dashboard", rotateWherePl: "panel Twojego dostawcy AI" };
  }
  if (id === "azure") return { provider: name, providerPl: name, rotateWhere: "the Azure portal", rotateWherePl: "portal Azure" };
  const info = PROVIDERS[id!];
  return {
    provider: name,
    providerPl: name,
    rotateWhere: info?.rotateWhere ?? `your ${name} account`,
    rotateWherePl: info?.rotateWherePl ?? `ustawienia konta ${name}`,
  };
}

const HOSTS: [string, string][] = [
  ["api.openai.com", "openai"],
  ["api.anthropic.com", "anthropic"],
  ["generativelanguage.googleapis.com", "gemini"],
  ["api.groq.com", "groq"],
  ["openrouter.ai/api", "openrouter"],
  ["api.mistral.ai", "mistral"],
  ["api.deepseek.com", "deepseek"],
  ["api.x.ai", "xai"],
  ["api.perplexity.ai", "perplexity"],
  // Azure OpenAI resources: https://<resource>.openai.azure.com
  ["openai.azure.com", "azure"],
];
const HOST_ID = new Map(HOSTS.map(([host, id]) => [host, id]));
const HOST_SOURCE = HOSTS.map(([host]) => host.replace(/[./]/g, (c) => `\\${c}`)).join("|");
/** A URL of a provider API (regional hosts such as eu.api.openai.com included): group 1 is the host, group 2 the path and query. */
const PROVIDER_URL = new RegExp(`(?:(?:https?|wss?):)?\\/\\/(?:[\\w-]+\\.)?(${HOST_SOURCE})(?![\\w.-])([^\\s"'\`<>)\\\\]*)`, "gi");
const ANY_HOST = new RegExp(`(?:${HOST_SOURCE})`, "i");

function hostId(host: string): string | undefined {
  return HOST_ID.get(host.toLowerCase());
}

/** Provider ids of all API URLs in a text. */
function hostsIn(text: string): Set<string> {
  const ids = new Set<string>();
  for (const m of text.matchAll(PROVIDER_URL)) {
    const id = hostId(m[1]!);
    if (id) ids.add(id);
  }
  return ids;
}

const SDK_IMPORT: [RegExp, string][] = [
  [/(?:from\s*|require\(\s*|import\(\s*)["']openai["']/, "openai"],
  [/(?:from\s*|require\(\s*|import\(\s*)["']@anthropic-ai\/sdk["']/, "anthropic"],
  [/(?:from\s*|require\(\s*|import\(\s*)["']groq-sdk["']/, "groq"],
];

/** Which provider a `new X({ …, dangerouslyAllowBrowser: true })` call talks to, when we can tell. */
function sdkProvider(text: string, objStart: number, apiKey: string | undefined, baseURL: string | undefined): string | undefined {
  // A key with a recognisable format says whose it is (in bundles, env values are inlined like this).
  const key = apiKey === undefined ? undefined : findProviderSecrets(apiKey)[0]?.provider;
  if (key && NAMES[key]) return key;
  if (baseURL !== undefined) {
    const fromUrl = hostsIn(baseURL);
    if (fromUrl.size === 1) return [...fromUrl][0];
    // Some other OpenAI-compatible service: we don't know whose key it is.
    if (/^["'`]https?:\/\//.test(baseURL) && !isOwnOrigin(baseURL)) return undefined;
  }
  const ctor = /new\s+([A-Za-z_$][\w$.]*)\s*\(\s*$/.exec(text.slice(Math.max(0, objStart - 80), objStart))?.[1];
  if (ctor) {
    const last = ctor.slice(ctor.lastIndexOf(".") + 1);
    if (last === "OpenAI") return "openai";
    if (last === "AzureOpenAI") return "azure";
    if (last === "Anthropic") return "anthropic";
    if (last === "Groq") return "groq";
  }
  const hosts = hostsIn(text);
  if (hosts.size === 1) return [...hosts][0];
  const imported = SDK_IMPORT.filter(([re]) => re.test(text)).map(([, id]) => id);
  return imported.length === 1 ? imported[0] : undefined;
}

/* ------------------------------------------------------------------------------------------------
 * Which environment variables reach the browser bundle. Frameworks copy only variables with a
 * public prefix into browser code, unless their config says otherwise (Vite's `define` or
 * `envPrefix`, Next.js's `env`). A server-only variable read in a file that also runs in the
 * browser is simply undefined there: no key is exposed.
 * --------------------------------------------------------------------------------------------- */

interface Project {
  dir: string;
  deps: Set<string>;
  /** Contents of the project's vite.config / next.config, when they were scanned. */
  viteConfig?: string;
  nextConfig?: string;
}

function dirOf(path: string): string {
  return path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "";
}

function keysOf(value: unknown): string[] {
  return value && typeof value === "object" ? Object.keys(value) : [];
}

/** The scanned projects (one per package.json), deepest first so the nearest one wins. */
function projectsOf(files: ScannedFile[]): Project[] {
  const projects: Project[] = [];
  for (const file of files) {
    if (file.name !== "package.json") continue;
    let pkg: Record<string, unknown>;
    try {
      pkg = JSON.parse(file.content) as Record<string, unknown>;
    } catch {
      continue;
    }
    projects.push({ dir: dirOf(file.path), deps: new Set([...keysOf(pkg.dependencies), ...keysOf(pkg.devDependencies)]) });
  }
  for (const file of files) {
    const m = /^(vite|next)\.config\.[cm]?[jt]s$/.exec(file.name);
    const project = m ? projects.find((p) => p.dir === dirOf(file.path)) : undefined;
    if (project) project[m![1] === "vite" ? "viteConfig" : "nextConfig"] = file.content;
  }
  return projects.sort((a, b) => b.dir.length - a.dir.length);
}

function projectOf(path: string, projects: Project[]): Project | undefined {
  return projects.find((p) => p.dir === "" || path.startsWith(p.dir + "/"));
}

/** Frameworks that inline only their own prefixed variables (REACT_APP_, EXPO_PUBLIC_ …) and have no config switch we read. */
const PREFIX_ONLY = ["react-scripts", "expo", "@vue/cli-service", "nuxt", "astro", "gatsby"];

/** Is `object.name` (`process.env.X`, `import.meta.env.X`) replaced with its value in browser code? */
function inBundle(object: string, name: string, project: Project | undefined): boolean {
  if (publicPrefixOf(name)) return true;
  // An unknown setup (a custom webpack DefinePlugin …) may inline anything.
  if (!project) return true;
  const mentions = (config: string | undefined, pattern: string) => config !== undefined && new RegExp(pattern).test(config);
  if (project.deps.has("next")) {
    // next.config `env: { NAME: … }` (or a spread of process.env) is inlined; nothing else is.
    return object === "process.env" && mentions(project.nextConfig, String.raw`\benv\s*:`) && mentions(project.nextConfig, String.raw`\b${name}\b|\.\.\.\s*process\.env\b`);
  }
  if (project.deps.has("vite") || project.viteConfig !== undefined) {
    // Vite's `define` can put anything in place of `process.env.X`, `process.env` or `import.meta.env.X`; `envPrefix` adds prefixes.
    const escaped = object.replace(/\./g, "\\.");
    if (mentions(project.viteConfig, String.raw`${escaped}\.${name}\b|["'\x60]${escaped}["'\x60]`)) return true;
    return object === "import.meta.env" && mentions(project.viteConfig, String.raw`\benvPrefix\b`);
  }
  return !PREFIX_ONLY.some((dep) => project.deps.has(dep));
}

/* ------------------------------------------------------------------------------------------------
 * Whose key is it? The rule is about the developer's own key. Keys that each user types in
 * ("bring your own key"), placeholder keys sent to the app's own proxy and short-lived keys
 * minted by a server are not leaks, so they are not flagged.
 * --------------------------------------------------------------------------------------------- */

const ENV_REF = /\b(import\.meta\.env|process\.env)\s*(?:\??\.\s*|\[\s*["'`])([A-Za-z_][A-Za-z0-9_]*)/g;
const SECRET_ENV_NAME = /KEY|TOKEN|SECRET/i;
const PUBLIC_ENV_NAME = /ANON|PUBLISHABLE|PUBLIC_KEY|SITE_KEY|FIREBASE|MAPS|MAPBOX|POSTHOG|SENTRY|RECAPTCHA|TURNSTILE|_PK$/i;

function secretEnvName(name: string): boolean {
  return SECRET_ENV_NAME.test(name) && !PUBLIC_ENV_NAME.test(name);
}

/**
 * Values a file reads that are always in the browser bundle without going through `process.env`:
 * SvelteKit's `$env/static/public` and `$env/dynamic/public`, Nuxt's `runtimeConfig.public`.
 */
function publicConfigNames(text: string): string[] {
  const names: string[] = [];
  for (const m of text.matchAll(/\bimport\s*\{([^{}]*)\}\s*from\s*["']\$env\/static\/public["']/g)) {
    names.push(...m[1]!.split(",").map((n) => n.trim().split(/\s+as\s+/)[0]!));
  }
  if (/["']\$env\/dynamic\/public["']/.test(text)) for (const m of text.matchAll(/\benv\.(PUBLIC_\w+)/g)) names.push(m[1]!);
  if (/\buseRuntimeConfig\b/.test(text)) for (const m of text.matchAll(/\.public\.([A-Za-z_$][\w$]*)/g)) names.push(snake(m[1]!));
  return names;
}

/** A long random literal assigned to a key-like name or sent in a key header: a key written into the code. */
const LITERAL_KEY = /(?:\b[A-Za-z_$][\w$]*?(?:key|token|secret)|authorization|api-key)["'`]?\s*[:=,]\s*["'`](?:Bearer\s+)?([A-Za-z0-9_.-]{20,200})["'`]/gi;

function isLiteralKey(value: string): boolean {
  return !isPlaceholder(value) && sensitiveSpans(value).length > 0;
}

/** The developer's own key is visibly used: a secret-named env value that reaches the bundle, or a key in the code. */
function developerKeyEvidence(text: string, st: Uint8Array, project: Project | undefined): boolean {
  for (const m of text.matchAll(ENV_REF)) {
    if (st[m.index] === CODE && secretEnvName(m[2]!) && inBundle(m[1]!, m[2]!, project)) return true;
  }
  if (publicConfigNames(text).some(secretEnvName)) return true;
  if (findProviderSecrets(text).length > 0) return true;
  for (const m of text.matchAll(LITERAL_KEY)) {
    if (st[m.index] !== COMMENT && isLiteralKey(m[1]!)) return true;
  }
  return false;
}

/** The app stores an AI key in the user's browser storage: each user brings their own key. */
const USER_KEY_STORAGE =
  /\b(?:localStorage|sessionStorage)\s*(?:\.\s*(?:getItem|setItem)\s*\(\s*|\[\s*)["'`][^"'`\n]*(?:api[_-]?key|openai|anthropic|claude|gemini|groq|openrouter|mistral|deepseek|grok|xai|perplexity|llm)[^"'`\n]*["'`]/i;

/** A base URL that points at the app's own server or a Supabase Edge Function (a proxy that adds the real key). */
function isOwnOrigin(baseURL: string): boolean {
  return (
    /^["'`]\/(?!\/)/.test(baseURL) ||
    /\blocation\s*\.\s*(?:origin|host|href)\b/.test(baseURL) ||
    /\/functions\/v1\//.test(baseURL) ||
    /^["'`]https?:\/\/(?:localhost|127\.0\.0\.1)[:/"'`]/.test(baseURL)
  );
}

type Verdict = "yes" | "no" | "unknown";

/** An env read: `import.meta.env.X`, `process.env["X"]` … (group 1 the object, group 2 the name). */
const ENV_READ = /\b(import\.meta\.env|process\.env)\s*(?:\??\.\s*|\[\s*["'`])([A-Za-z_]\w*)/;

/** Is the `apiKey` value of an SDK client the developer's real key? */
function apiKeyVerdict(expr: string | undefined, project: Project | undefined): Verdict {
  if (expr === undefined) return "unknown";
  const env = ENV_READ.exec(expr);
  if (env) return inBundle(env[1]!, env[2]!, project) ? "yes" : "no";
  // Server runtimes' env APIs don't exist in browsers.
  if (/\b(?:Deno|Bun)\.env\b/.test(expr)) return "no";
  if (findProviderSecrets(expr).length > 0) return "yes";
  // Short-lived keys minted by a server (OpenAI Realtime client secrets and similar).
  if (/client_?secret|ephemeral/i.test(expr)) return "no";
  // A key the user typed in and the browser remembers.
  if (/\b(?:localStorage|sessionStorage)\b/.test(expr)) return "no";
  // A function that fetches a key at run time.
  if (/^(?:async\b|function\b)|=>/.test(expr)) return "no";
  const literal = /^(["'`])([^"'`]*)\1$/.exec(expr);
  if (literal && !literal[2]!.includes("${")) {
    const value = literal[2]!;
    return value.length < 20 || isPlaceholder(value) ? "no" : "yes";
  }
  return "unknown";
}

/**
 * Where the key passed to an SDK constructor visibly comes from: an env value that reaches the
 * bundle, or a key written into the code (one identifier is followed to its declaration).
 * Anything else (user input, browser storage, a function, a server-made token, an object's
 * field) gives no answer, so the call isn't reported.
 */
function visibleKeySource(expr: string | undefined, text: string, project: Project | undefined): { en: string; pl: string } | undefined {
  let value = expr?.trim();
  if (!value) return undefined;
  if (/^[A-Za-z_$][\w$]*$/.test(value)) {
    const name = value.replace(/\$/g, "\\$");
    value = new RegExp(String.raw`\b(?:const|let|var)\s+${name}\s*(?::\s*string\s*)?=\s*([^;\n]+)`).exec(text)?.[1]!.trim();
    if (!value) return undefined;
  }
  // `process.env.X`, optionally with `!`, `as string` or an empty fallback.
  const env = /^(import\.meta\.env|process\.env)\s*(?:\??\.\s*([A-Za-z_]\w*)|\[\s*["'`]([A-Za-z_]\w*)["'`]\s*\])\s*(?:!|as\s+string|(?:\?\?|\|\|)\s*(?:""|''|``))?$/.exec(value);
  if (env) {
    const read = `${env[1]}.${env[2] ?? env[3]}`;
    return inBundle(env[1]!, env[2] ?? env[3]!, project) ? { en: `it reads the key from ${read}`, pl: `czyta klucz z ${read}` } : undefined;
  }
  const literal = /^(["'`])([^"'`$]+)\1$/.exec(value);
  if (literal && (findProviderSecrets(literal[2]!).length > 0 || isLiteralKey(literal[2]!))) {
    return { en: "the key is written into the code", pl: "klucz jest wpisany w kod" };
  }
  return undefined;
}

/* ------------------------------------------------------------------------------------------------
 * Requests. A direct call needs a URL that a request actually goes to: the first argument of
 * fetch, axios, ky, a WebSocket …, the `url` or `baseURL` of a request client, or a constant
 * that ends up there. Provider URLs in catalogues, settings lists and code samples shown on a
 * page are not requests.
 * --------------------------------------------------------------------------------------------- */

/** The text with everything but code blanked out (same length): strings, comments and regexes become spaces. */
function codeView(text: string, st: Uint8Array): string {
  let out = "";
  for (let i = 0; i < text.length; i++) out += st[i] === CODE || text[i] === "\n" ? text[i] : " ";
  return out;
}

/** Calls whose first argument is the URL of a request. */
const REQUEST_CALL =
  /(?:(?<![\w$.])(?:fetch|\$fetch|ofetch|ky|axios|got|request|superagent|fetchEventSource|useFetch)|\.(?:get|post|put|patch|delete|head|request|stream|fetch|ajax|getJSON))\s*\(|\bnew\s+(?:WebSocket|EventSource|Request)\s*\(|\.open\s*\(\s*["'`]\s*,/g;
/** Calls that take a request config object (`axios.create({ baseURL })`, `ky.create({ prefixUrl })`, `$.ajax({ url })`). */
const REQUEST_CONFIG = /(?:(?<![\w$.])(?:axios|ky|got|ofetch|\$fetch|request)|\.(?:create|extend|request|ajax))\s*\(\s*\{/g;
const URL_PROP = /(?<![\w$.])(?:url|baseURL|baseUrl|prefixUrl)\s*:\s*/g;
const IDENTIFIER = /[A-Za-z_$][\w$]*/g;

/** Where the argument that starts at `from` ends (at a top-level `,` or `)`). */
function argumentEnd(code: string, from: number): number {
  let depth = 0;
  for (let i = from; i < code.length; i++) {
    const c = code[i];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") {
      if (depth === 0) return i;
      depth--;
    } else if (c === "," && depth === 0) return i;
  }
  return code.length;
}

interface Requests {
  /** Offsets of opening quotes of strings that are request URLs. */
  strings: Set<number>;
  /** Identifiers that request URLs are built from, followed through their declarations. */
  names: Set<string>;
}

function requestsIn(code: string): Requests {
  const strings = new Set<number>();
  const names = new Set<string>();
  const addArgument = (from: number, to: number) => {
    const arg = code.slice(from, to);
    const start = from + arg.length - arg.trimStart().length;
    if (/["'`]/.test(code[start] ?? "")) strings.add(start);
    for (const id of arg.matchAll(IDENTIFIER)) names.add(id[0]);
  };
  for (const m of code.matchAll(REQUEST_CALL)) {
    const from = m.index + m[0].length;
    addArgument(from, argumentEnd(code, from));
  }
  for (const m of code.matchAll(REQUEST_CONFIG)) {
    const open = m.index + m[0].length - 1;
    const close = argumentEnd(code, open + 1);
    for (const p of code.slice(open, close).matchAll(URL_PROP)) {
      const from = open + p.index + p[0].length;
      addArgument(from, argumentEnd(code, from));
    }
  }
  // `const url = \`${BASE}/chat\``: the names a request URL is built from count too.
  for (let round = 0; round < 3; round++) {
    const before = names.size;
    for (const name of [...names]) {
      const decl = new RegExp(String.raw`(?<![\w$.])${name.replace(/\$/g, "\\$")}\s*(?::[^=;\n]*)?=(?![=>])`).exec(code);
      if (!decl) continue;
      const from = decl.index + decl[0].length;
      for (const id of code.slice(from, argumentEnd(code, from)).matchAll(IDENTIFIER)) names.add(id[0]);
    }
    if (names.size === before) break;
  }
  return { strings, names };
}

/** Is the provider URL whose string opens at `quote` a request target? */
function isRequestUrl(text: string, st: Uint8Array, code: string, quote: number, requests: Requests): boolean {
  if (requests.strings.has(quote)) return true;
  const before = code.slice(Math.max(0, quote - 200), quote);
  // `const API_URL = "…"`, `this.baseUrl = "…"`, a class field.
  const assigned = /(?<![\w$])([A-Za-z_$][\w$]*)\s*(?::[^=;\n]*)?=\s*$/.exec(before);
  if (assigned && !/[=!<>]=\s*$/.test(before)) return requests.names.has(assigned[1]!);
  // `{ chat: "…" }` in an object that is assigned to a name a request uses, or a property a request reads.
  const property = /([A-Za-z_$][\w$]*)\s*:\s*$/.exec(before);
  if (!property) return false;
  if (requests.names.has(property[1]!)) return true;
  const object = enclosingObject(text, st, quote);
  const owner = object ? /(?<![\w$.])([A-Za-z_$][\w$]*)\s*(?::[^=;\n]*)?=\s*$/.exec(code.slice(Math.max(0, object[0] - 200), object[0])) : null;
  return !!owner && requests.names.has(owner[1]!);
}

/* ------------------------------------------------------------------------------------------------
 * The checks
 * --------------------------------------------------------------------------------------------- */

/** Files that can hold JavaScript (docs, JSON and source maps are left out). */
const CODE_EXT = new Set(["js", "jsx", "ts", "tsx", "mjs", "cjs", "mts", "cts", "vue", "svelte", "astro", "html", "htm"]);

/** Type declarations describe options; they never run. */
const TYPES_FILE = /\.d\.[cm]?ts$/;

const SDK_FLAG = /(["']?)\bdangerouslyAllowBrowser\1\s*:\s*(?:true\b|!0(?![\w.]))/g;
const ANTHROPIC_HEADER = /(["'`])anthropic-dangerous-direct-browser-access\1\s*[:,]\s*(?:(["'`])true\2|true\b|!0(?![\w.]))/gi;
/** Header names and URL parameters that carry a key (may be inside strings). Azure OpenAI uses `api-key`. */
const KEY_HEADER = /(["'`]?)\b(?:authorization|x-api-key|x-goog-api-key|api-key)\1\s*[:,]|[?&]key=/gi;
/** `apiKey`, `OPENAI_API_KEY` … as a whole word of code (not `hasApiKey` or `requiresApiKey`). */
const KEY_NAME = /(?<![A-Za-z0-9])[aA][pP][iI]_?[kK][eE][yY](?![a-z])/g;

/**
 * SDKs that work in the browser without an opt-in flag, so nothing warns about the key:
 * Google's Gen AI SDKs and the Vercel AI SDK's providers. The constructor names the provider
 * (`createOpenAICompatible` by its base URL).
 */
const BROWSER_SDK_IMPORT = /(?:from\s*|require\(\s*|import\(\s*)["'](?:@google\/genai|@google\/generative-ai|@ai-sdk\/[\w-]+|@openrouter\/ai-sdk-provider)["']/;
const BROWSER_SDK_CALL =
  /\bnew\s+(GoogleGenAI|GoogleGenerativeAI)\s*\(|(?<![\w$.])(createOpenAI|createAnthropic|createGoogleGenerativeAI|createGroq|createMistral|createXai|createDeepSeek|createPerplexity|createOpenRouter|createOpenAICompatible)\s*\(/g;
const BROWSER_SDK_PROVIDER: Record<string, string> = {
  GoogleGenAI: "gemini",
  GoogleGenerativeAI: "gemini",
  createGoogleGenerativeAI: "gemini",
  createOpenAI: "openai",
  createAnthropic: "anthropic",
  createGroq: "groq",
  createMistral: "mistral",
  createXai: "xai",
  createDeepSeek: "deepseek",
  createPerplexity: "perplexity",
  createOpenRouter: "openrouter",
};

/** OpenAI Realtime browser connections use short-lived keys; only the endpoints that mint them need the real key. */
function isEphemeralRealtime(path: string): boolean {
  return /^\/v1\/realtime(?![\w-])/i.test(path) && !/^\/v1\/realtime\/(?:client_secrets|sessions|transcription_sessions)/i.test(path);
}

/** Gemini Live API with an ephemeral token (passed as access_token or with the "Token" auth scheme). */
function isGeminiEphemeral(path: string, text: string): boolean {
  return /BidiGenerateContent/i.test(path) && (/access_token/.test(path) || /access_token|auth_tokens|["'`]Token\s/.test(text));
}

/** A bare base URL (as SDKs keep it), not a request to a specific endpoint. */
function isBaseUrl(path: string): boolean {
  const p = path.split(/[?#]/)[0]!.replace(/\/+$/, "");
  return p.replace(/^\/openai(?=\/|$)/i, "").replace(/^\/v\d+[a-z0-9]*(?=\/|$)/i, "") === "";
}

/** Minified code (a line of thousands of characters): a bundle, even outside a build folder (e.g. public/vendor/). */
function looksMinified(text: string): boolean {
  let start = 0;
  while (start < text.length) {
    let end = text.indexOf("\n", start);
    if (end === -1) end = text.length;
    if (end - start > 3000) return true;
    start = end + 1;
  }
  return false;
}

function finding(ctx: ScanContext, file: ScannedFile, index: number, length: number, variant: string, provider: string | undefined, extra: Record<string, string> = {}): Finding {
  return ctx.findingAt(file, index, {
    ruleId: RULE_ID,
    severity: variant === "unsure" ? "warning" : "critical",
    variant,
    vars: { ...llmVars(provider), ...extra },
    length,
  });
}

/** `new GoogleGenAI({ apiKey })`, `createOpenAI({ apiKey })` … with the developer's key, in browser code. */
function browserSdkFindings(ctx: ScanContext, file: ScannedFile, st: Uint8Array, project: Project | undefined, reported: Set<string>): Finding[] {
  const text = file.content;
  const build = file.kind === "build";
  if (!build && !BROWSER_SDK_IMPORT.test(text)) return [];
  const code = codeView(text, st);
  const out: Finding[] = [];
  for (const m of text.matchAll(BROWSER_SDK_CALL)) {
    if (st[m.index] !== CODE) continue;
    const ctor = (m[1] ?? m[2])!;
    const open = m.index + m[0].length;
    const arg = text.slice(open, argumentEnd(code, open)).trim();
    let apiKey: string | undefined = arg;
    let provider = BROWSER_SDK_PROVIDER[ctor];
    const object = arg.startsWith("{") ? enclosingObject(text, st, open + text.slice(open).indexOf("{") + 1) : null;
    if (object) {
      const props = objectProps(text, st, object[0], object[1]);
      apiKey = props.get("apiKey");
      // `baseURL`, or Google's `httpOptions: { baseUrl }`.
      const baseURL = /\bbase(?:URL|Url)\s*:\s*([^,}\n]+)/.exec(codeSlice(text, st, object[0], object[1]))?.[1]!.trim();
      if (ctor === "createOpenAICompatible") provider = baseURL === undefined ? undefined : [...hostsIn(baseURL)][0];
      // The app's own proxy, which adds the real key on the server.
      if (baseURL !== undefined && isOwnOrigin(baseURL)) continue;
    }
    if (!provider || reported.has(provider)) continue;
    const source = visibleKeySource(apiKey, text, project);
    // In build output only a key written into the bundle counts (env values are inlined there).
    if (!source || (build && findProviderSecrets(apiKey ?? "").length === 0)) continue;
    out.push(finding(ctx, file, m.index + m[0].indexOf(ctor), ctor.length, "sdk-browser", provider, { keySource: source.en, keySourcePl: source.pl }));
    reported.add(provider);
  }
  return out;
}

function checkFile(ctx: ScanContext, file: ScannedFile, project: Project | undefined): Finding[] {
  const text = file.content;
  const hasFlag = text.includes("dangerouslyAllowBrowser");
  const hasHeader = /anthropic-dangerous-direct-browser-access/i.test(text);
  const browser = file.kind === "client" || file.kind === "build";
  const directCalls = browser && ANY_HOST.test(text);
  const browserSdk = browser && text.search(BROWSER_SDK_CALL) !== -1;
  if (!hasFlag && !hasHeader && !directCalls && !browserSdk) return [];

  const st = lexStates(text);
  const out: Finding[] = [];
  const reported = new Set<string>();
  const build = file.kind === "build" || looksMinified(text);
  let evidence: boolean | undefined;
  /** The developer's own key is visibly used in this file (computed once, only when needed). */
  const hasEvidence = () => (evidence ??= developerKeyEvidence(text, st, project));
  /**
   * How sure a finding is. With the developer's key in sight, critical. In a bundle (which
   * also holds library code) or in an app where each user stores their own key, nothing.
   * Otherwise a warning that asks where the key comes from.
   */
  const level = (): "critical" | "unsure" | "none" => (hasEvidence() ? "critical" : build || USER_KEY_STORAGE.test(text) ? "none" : "unsure");
  const report = (index: number, length: number, variant: string, provider: string | undefined, sure: boolean) => {
    const how = sure ? "critical" : level();
    if (how === "none") return;
    out.push(finding(ctx, file, index, length, how === "unsure" ? "unsure" : variant, provider));
    reported.add(provider ?? "");
  };

  // (a) `dangerouslyAllowBrowser: true` in the OpenAI, Anthropic or another official SDK.
  if (hasFlag) {
    for (const m of text.matchAll(SDK_FLAG)) {
      const index = m.index;
      if (st[index] !== CODE) continue;
      // A property of an object literal, not words in JSX text that happen to read the same.
      const before = previousCodeChar(text, st, index);
      if (before !== "{" && before !== ",") continue;
      const object = enclosingObject(text, st, index);
      const props = object ? objectProps(text, st, object[0], object[1]) : new Map<string, string>();
      const baseURL = props.get("baseURL") ?? props.get("baseUrl");
      const verdict = apiKeyVerdict(props.get("apiKey"), project);
      if (verdict === "no") continue;
      if (verdict === "unknown" && baseURL !== undefined && isOwnOrigin(baseURL) && !hasEvidence()) continue;
      const provider = sdkProvider(text, object?.[0] ?? index, props.get("apiKey"), baseURL);
      const keyIndex = index + m[0].indexOf("dangerouslyAllowBrowser");
      report(keyIndex, m[0].length - (keyIndex - index), "sdk-flag", provider, verdict === "yes");
      break;
    }
  }

  // (b) The header the Anthropic SDK sends in browser mode, set by hand.
  if (hasHeader) {
    for (const m of text.matchAll(ANTHROPIC_HEADER)) {
      const index = m.index;
      if (st[index] !== CODE) continue;
      if (!"{,([".includes(previousCodeChar(text, st, index) || "?")) continue;
      // The Anthropic SDK's own code adds the header right after checking its browser flag.
      if (text.slice(Math.max(0, index - 200), index).includes("dangerouslyAllowBrowser")) continue;
      if (!reported.has("anthropic")) report(index, m[0].length, "anthropic-header", "anthropic", false);
      break;
    }
  }

  // (c) SDKs that need no flag in the browser, given the developer's key.
  if (browserSdk) out.push(...browserSdkFindings(ctx, file, st, project, reported));

  // (d) Direct requests to a provider's API from browser code, with a key.
  if (directCalls) {
    let setsKey: boolean | undefined;
    let code: string | undefined;
    let requests: Requests | undefined;
    for (const m of text.matchAll(PROVIDER_URL)) {
      const index = m.index;
      const provider = hostId(m[1]!);
      const path = m[2] ?? "";
      if (!provider || reported.has(provider) || st[index] !== STRING) continue;
      // The URL must start the string: in "curl https://…" or a sentence it's an example, not a request.
      if (st[index - 1] !== CODE || !/["'`]/.test(text[index - 1] ?? "")) continue;
      if (provider === "openai" && isEphemeralRealtime(path)) continue;
      if (provider === "gemini" && isGeminiEphemeral(path, text)) continue;
      // SDKs keep the provider's bare base URL as a default (bundles and vendored SDK code hold them),
      // so a base URL counts only next to the developer's own key, and never in a bundle.
      if (isBaseUrl(path) && (build || !hasEvidence())) continue;
      code ??= codeView(text, st);
      requests ??= requestsIn(code);
      if (!isRequestUrl(text, st, code, index - 1, requests)) continue;
      setsKey ??=
        [...text.matchAll(KEY_HEADER)].some((k) => st[k.index] !== COMMENT) ||
        [...text.matchAll(KEY_NAME)].some((k) => st[k.index] === CODE);
      if (!setsKey) break;
      report(index, m[0].length, "direct-call", provider, false);
      break;
    }
  }
  return out;
}

/**
 * An LLM API used straight from the browser, which hands the API key to everyone who opens the
 * app: the SDKs' `dangerouslyAllowBrowser: true`, the Anthropic browser-access header, SDKs that
 * need no flag in the browser (Google Gen AI, the Vercel AI SDK's providers) given the developer's
 * key, or requests to a provider's API from browser code that also sets a key. At most one finding
 * per file and variant, and one per provider. With the developer's key in sight (an env value that
 * reaches the bundle, a key written into the code) a finding is critical; without it, a warning
 * asks where the key comes from ("unsure"). Keys users bring themselves, placeholder keys sent to
 * the app's own proxy and short-lived Realtime / Live API keys are not flagged. In build output,
 * which also holds library code, a finding needs a visible key.
 */
export const llmKeyInBrowser: Rule = {
  id: RULE_ID,
  severity: "critical",
  summary: {
    title: {
      en: "AI API called from the browser",
      pl: "API modelu AI wywoływane z przeglądarki",
    },
    description: {
      en: "Finds AI model APIs (OpenAI, Anthropic, Google Gemini and others) called straight from browser code, which hands your API key to every visitor: SDKs switched to browser mode (dangerouslyAllowBrowser: true), SDK clients such as new GoogleGenAI({ apiKey }), and direct requests to the provider's API with a key. An SDK client is reported when its key is written into the code or comes from a public variable. For browser mode and direct requests, when shipbelt can't see where the key comes from (it may be one each user types in), it only warns.",
      pl: "Wyszukuje wywołania API modeli AI (OpenAI, Anthropic, Google Gemini i innych) prosto z kodu przeglądarki, co daje Twój klucz API każdemu odwiedzającemu: SDK przełączone w tryb przeglądarki (dangerouslyAllowBrowser: true), klientów SDK, takich jak new GoogleGenAI({ apiKey }), i bezpośrednie zapytania z kluczem do API dostawcy. Klient SDK jest zgłaszany, gdy jego klucz jest wpisany w kod albo pochodzi z publicznej zmiennej. Przy trybie przeglądarki i bezpośrednich zapytaniach, gdy shipbelt nie widzi, skąd pochodzi klucz (może to być klucz, który wpisuje każdy użytkownik), tylko ostrzega.",
    },
  },
  text: {
    title: {
      en: "{provider} API key exposed in the browser",
      pl: "Klucz API {providerPl} trafia do przeglądarki",
    },
    what: {
      en: "{file} sends requests straight from the browser to the {provider} API, together with an API key. For that to work, the key has to be in the code that everyone who opens your app downloads.",
      pl: "Plik {file} wysyła zapytania prosto z przeglądarki do API {providerPl}, razem z kluczem API. Żeby to działało, klucz musi być w kodzie, który pobiera każdy, kto otworzy aplikację.",
    },
    impact: {
      en: "Anyone can open the browser's developer tools, copy the key and use it as their own. OpenAI and Google both warn that a key exposed like this lets others make requests on your behalf: you get the bill, they use up your quota, and some data in your account can be exposed.",
      pl: "Każdy może otworzyć narzędzia deweloperskie przeglądarki, skopiować klucz i używać go jak własnego. OpenAI i Google ostrzegają, że tak ujawniony klucz pozwala innym wysyłać zapytania w Twoim imieniu: rachunek płacisz Ty, oni zużywają Twój limit, a część danych na Twoim koncie może wyciec.",
    },
    fix: {
      en: [
        "Create a server-side endpoint for the AI feature: an API route, a server function or an edge function (for example a Supabase Edge Function). Only that endpoint talks to the {provider} API.",
        "Keep the key in that endpoint's secrets or in a server-only environment variable, without a public prefix such as VITE_ or NEXT_PUBLIC_.",
        "In the endpoint, check that the user is logged in and limit how many requests each user can make (rate limiting), so nobody can use it to run AI requests at your expense.",
        "Change {file} so it calls your endpoint instead of the {provider} API, and remove the key from all browser code.",
        "Rebuild and redeploy, so the old version with the key stops being served.",
      ],
      pl: [
        "Utwórz po stronie serwera endpoint dla funkcji AI: endpoint API, funkcję serwerową albo edge function (np. Supabase Edge Function). Tylko ten endpoint łączy się z API {providerPl}.",
        "Trzymaj klucz w sekretach tego endpointu albo w zmiennej środowiskowej dostępnej tylko na serwerze, bez publicznego prefiksu typu VITE_ czy NEXT_PUBLIC_.",
        "W endpoincie sprawdzaj, czy użytkownik jest zalogowany, i ograniczaj liczbę zapytań na użytkownika (rate limiting), żeby nikt nie korzystał z AI na Twój koszt.",
        "Zmień plik {file} tak, żeby wywoływał Twój endpoint zamiast API {providerPl}, i usuń klucz z całego kodu przeglądarki.",
        "Zbuduj i wdróż aplikację ponownie, żeby stara wersja z kluczem przestała być serwowana.",
      ],
    },
    rotate: {
      en: "If this code was ever published or shared, even as a preview link, treat the key as leaked: anyone could have copied it, and moving the code to a server doesn't undo that. Create a new key and delete the old one in {rotateWhere}, keep the new key only on the server, and check your usage for requests you don't recognise.",
      pl: "Jeśli ten kod został kiedykolwiek opublikowany lub udostępniony, nawet jako link do podglądu, traktuj klucz jak wyciek: każdy mógł go skopiować, a przeniesienie kodu na serwer tego nie cofnie. Utwórz nowy klucz i usuń stary (zrobisz to tutaj: {rotateWherePl}), nowy klucz trzymaj tylko na serwerze i sprawdź zużycie, czy nie ma zapytań, których nie rozpoznajesz.",
    },
    variants: {
      "sdk-flag": {
        what: {
          en: "{file} creates its {provider} client with `dangerouslyAllowBrowser: true`. The official SDKs block use in the browser by default to avoid exposing your secret API key. This setting switches that protection off so the SDK can run in the browser, where the key is part of the code that everyone who opens your app downloads.",
          pl: "Plik {file} tworzy klienta {providerPl} z ustawieniem `dangerouslyAllowBrowser: true`. Oficjalne SDK domyślnie blokują działanie w przeglądarce, żeby nie ujawniać Twojego sekretnego klucza API. To ustawienie wyłącza tę blokadę, żeby SDK mogło działać w przeglądarce, a tam klucz jest częścią kodu, który pobiera każdy, kto otworzy aplikację.",
        },
        fix: {
          en: [
            "Create a server-side endpoint for the AI feature: an API route, a server function or an edge function (for example a Supabase Edge Function). Use the SDK only there, without `dangerouslyAllowBrowser`.",
            "Keep the key in that endpoint's secrets or in a server-only environment variable, without a public prefix such as VITE_ or NEXT_PUBLIC_.",
            "In the endpoint, check that the user is logged in and limit how many requests each user can make (rate limiting), so nobody can use it to run AI requests at your expense.",
            "Remove the SDK client from {file}, call your endpoint instead, and remove the key from all browser code.",
            "Rebuild and redeploy, so the old version with the key stops being served.",
          ],
          pl: [
            "Utwórz po stronie serwera endpoint dla funkcji AI: endpoint API, funkcję serwerową albo edge function (np. Supabase Edge Function). Używaj SDK tylko tam, bez `dangerouslyAllowBrowser`.",
            "Trzymaj klucz w sekretach tego endpointu albo w zmiennej środowiskowej dostępnej tylko na serwerze, bez publicznego prefiksu typu VITE_ czy NEXT_PUBLIC_.",
            "W endpoincie sprawdzaj, czy użytkownik jest zalogowany, i ograniczaj liczbę zapytań na użytkownika (rate limiting), żeby nikt nie korzystał z AI na Twój koszt.",
            "Usuń klienta SDK z pliku {file}, wywołuj zamiast niego swój endpoint i usuń klucz z całego kodu przeglądarki.",
            "Zbuduj i wdróż aplikację ponownie, żeby stara wersja z kluczem przestała być serwowana.",
          ],
        },
      },
      "anthropic-header": {
        what: {
          en: "{file} sends the `anthropic-dangerous-direct-browser-access` header. Anthropic's own SDK adds this header only when its browser mode is on, and keeps that mode off by default to avoid exposing your secret API key. It means your app calls the Claude API straight from the browser, so the key sent with these requests is in the code that everyone who opens your app downloads.",
          pl: "Plik {file} wysyła nagłówek `anthropic-dangerous-direct-browser-access`. SDK Anthropic dodaje go tylko wtedy, gdy włączony jest tryb przeglądarkowy, a ten tryb jest domyślnie wyłączony, żeby nie ujawniać Twojego sekretnego klucza API. To znaczy, że aplikacja łączy się z API Claude prosto z przeglądarki, więc klucz wysyłany razem z zapytaniami jest w kodzie, który pobiera każdy, kto otworzy aplikację.",
        },
        fix: {
          en: [
            "Create a server-side endpoint for the AI feature: an API route, a server function or an edge function (for example a Supabase Edge Function). Only that endpoint talks to the Claude API.",
            "Keep the key in that endpoint's secrets or in a server-only environment variable, without a public prefix such as VITE_ or NEXT_PUBLIC_.",
            "In the endpoint, check that the user is logged in and limit how many requests each user can make (rate limiting), so nobody can use it to run AI requests at your expense.",
            "Remove the direct request and the `anthropic-dangerous-direct-browser-access` header from {file}, call your endpoint instead, and remove the key from all browser code.",
            "Rebuild and redeploy, so the old version with the key stops being served.",
          ],
          pl: [
            "Utwórz po stronie serwera endpoint dla funkcji AI: endpoint API, funkcję serwerową albo edge function (np. Supabase Edge Function). Tylko ten endpoint łączy się z API Claude.",
            "Trzymaj klucz w sekretach tego endpointu albo w zmiennej środowiskowej dostępnej tylko na serwerze, bez publicznego prefiksu typu VITE_ czy NEXT_PUBLIC_.",
            "W endpoincie sprawdzaj, czy użytkownik jest zalogowany, i ograniczaj liczbę zapytań na użytkownika (rate limiting), żeby nikt nie korzystał z AI na Twój koszt.",
            "Usuń z pliku {file} bezpośrednie zapytanie i nagłówek `anthropic-dangerous-direct-browser-access`, wywołuj zamiast tego swój endpoint i usuń klucz z całego kodu przeglądarki.",
            "Zbuduj i wdróż aplikację ponownie, żeby stara wersja z kluczem przestała być serwowana.",
          ],
        },
      },
      "sdk-browser": {
        what: {
          en: "{file} creates a {provider} client in browser code, and {keySource}. In the browser, that key is part of the code that everyone who opens your app downloads.",
          pl: "Plik {file} tworzy klienta {providerPl} w kodzie przeglądarki, a {keySourcePl}. W przeglądarce ten klucz jest częścią kodu, który pobiera każdy, kto otworzy aplikację.",
        },
        fix: {
          en: [
            "Create a server-side endpoint for the AI feature: an API route, a server function or an edge function (for example a Supabase Edge Function). Use the SDK only there.",
            "Keep the key in that endpoint's secrets or in a server-only environment variable, without a public prefix such as VITE_ or NEXT_PUBLIC_.",
            "In the endpoint, check that the user is logged in and limit how many requests each user can make (rate limiting), so nobody can use it to run AI requests at your expense.",
            "Remove the SDK client from {file}, call your endpoint instead, and remove the key from all browser code, including build settings that copy it there (such as Vite's define).",
            "Rebuild and redeploy, so the old version with the key stops being served.",
          ],
          pl: [
            "Utwórz po stronie serwera endpoint dla funkcji AI: endpoint API, funkcję serwerową albo edge function (np. Supabase Edge Function). Używaj SDK tylko tam.",
            "Trzymaj klucz w sekretach tego endpointu albo w zmiennej środowiskowej dostępnej tylko na serwerze, bez publicznego prefiksu typu VITE_ czy NEXT_PUBLIC_.",
            "W endpoincie sprawdzaj, czy użytkownik jest zalogowany, i ograniczaj liczbę zapytań na użytkownika (rate limiting), żeby nikt nie korzystał z AI na Twój koszt.",
            "Usuń klienta SDK z pliku {file}, wywołuj zamiast niego swój endpoint i usuń klucz z całego kodu przeglądarki, także z ustawień builda, które go tam kopiują (np. define w Vite).",
            "Zbuduj i wdróż aplikację ponownie, żeby stara wersja z kluczem przestała być serwowana.",
          ],
        },
      },
      unsure: {
        title: {
          en: "{provider} API called from the browser: check where the key comes from",
          pl: "API {providerPl} wywoływane z przeglądarki: sprawdź, skąd pochodzi klucz",
        },
        what: {
          en: "{file} talks to the {provider} API straight from the browser, with an API key. shipbelt couldn't see where that key comes from. If it's your own key (from an environment variable, a config file or the code), it's in the code that everyone who opens your app downloads. If each user enters their own key, or your server hands out short-lived keys, this is fine.",
          pl: "Plik {file} łączy się z API {providerPl} prosto z przeglądarki, z kluczem API. shipbelt nie widzi, skąd pochodzi ten klucz. Jeśli to Twój własny klucz (ze zmiennej środowiskowej, pliku konfiguracyjnego albo z kodu), jest w kodzie, który pobiera każdy, kto otworzy aplikację. Jeśli każdy użytkownik wpisuje własny klucz albo Twój serwer wydaje krótkotrwałe klucze, wszystko jest w porządku.",
        },
        impact: {
          en: "If it's your key, anyone can open the browser's developer tools, copy it and use it as their own: you get the bill and they use up your quota. If users bring their own keys, you can ignore this warning.",
          pl: "Jeśli to Twój klucz, każdy może otworzyć narzędzia deweloperskie przeglądarki, skopiować go i używać jak własnego: rachunek płacisz Ty, a oni zużywają Twój limit. Jeśli użytkownicy wpisują własne klucze, możesz zignorować to ostrzeżenie.",
        },
        fix: {
          en: [
            "Check where the key used in {file} comes from. If each user enters their own key, you can leave it as it is and add the comment // shipbelt-ignore at the end of line {line} of {file}.",
            "If it's your own key, create a server-side endpoint for the AI feature (an API route, a server function or an edge function such as a Supabase Edge Function) and keep the key there, in a server-only environment variable or the endpoint's secrets.",
            "In the endpoint, check that the user is logged in and limit how many requests each user can make, so nobody can use it to run AI requests at your expense.",
            "Change {file} so it calls your endpoint instead of the {provider} API, remove the key from all browser code, then rebuild and redeploy.",
          ],
          pl: [
            "Sprawdź, skąd pochodzi klucz używany w pliku {file}. Jeśli każdy użytkownik wpisuje własny klucz, możesz to tak zostawić i dodać na końcu linii {line} pliku {file} komentarz // shipbelt-ignore.",
            "Jeśli to Twój własny klucz, utwórz po stronie serwera endpoint dla funkcji AI (endpoint API, funkcję serwerową albo edge function, np. Supabase Edge Function) i trzymaj klucz tam, w zmiennej środowiskowej dostępnej tylko na serwerze albo w sekretach endpointu.",
            "W endpoincie sprawdzaj, czy użytkownik jest zalogowany, i ograniczaj liczbę zapytań na użytkownika, żeby nikt nie korzystał z AI na Twój koszt.",
            "Zmień plik {file} tak, żeby wywoływał Twój endpoint zamiast API {providerPl}, usuń klucz z całego kodu przeglądarki, a potem zbuduj i wdróż aplikację ponownie.",
          ],
        },
        rotate: {
          en: "If it's your own key and this code was ever published or shared, even as a preview link, treat the key as leaked: create a new key and delete the old one in {rotateWhere}, and keep the new key only on the server.",
          pl: "Jeśli to Twój własny klucz, a ten kod został kiedykolwiek opublikowany lub udostępniony, nawet jako link do podglądu, traktuj klucz jak wyciek: utwórz nowy klucz i usuń stary (zrobisz to tutaj: {rotateWherePl}), a nowy klucz trzymaj tylko na serwerze.",
        },
      },
    },
  },
  prompts: {
    generic: {
      en: "My app calls the {provider} API directly from browser code in {file} (line {line}), so the API key is shipped to everyone who opens the app. Move this AI call to the server: create a server-side endpoint or a serverless/edge function that keeps the key in a server-only environment variable or secret (no public prefix such as VITE_ or NEXT_PUBLIC_), checks that the user is logged in, and limits how many requests each user can make. Change the browser code to call that endpoint, and remove the key, any `dangerouslyAllowBrowser` option and any direct requests to the provider from all client-side code. Never print the key. List every file you changed, and remind me that I still have to replace the key because it was exposed.",
      pl: "Moja aplikacja wywołuje API {providerPl} bezpośrednio z kodu przeglądarki w pliku {file} (linia {line}), więc klucz API dostaje każdy, kto ją otworzy. Przenieś to wywołanie AI na serwer: utwórz endpoint po stronie serwera albo funkcję serverless/edge, która trzyma klucz w zmiennej środowiskowej lub sekrecie dostępnym tylko na serwerze (bez publicznego prefiksu typu VITE_ czy NEXT_PUBLIC_), sprawdza, czy użytkownik jest zalogowany, i ogranicza liczbę zapytań na użytkownika. Zmień kod przeglądarki tak, żeby wywoływał ten endpoint, i usuń z całego kodu klienta klucz, opcję `dangerouslyAllowBrowser` oraz bezpośrednie zapytania do dostawcy. Nigdy nie wypisuj klucza. Wymień wszystkie zmienione pliki i przypomnij mi, że klucz muszę jeszcze wymienić, bo został ujawniony.",
    },
    builder: {
      en: "Security fix: the AI feature calls the {provider} API straight from the frontend, which exposes the API key to every visitor. Move the AI call into a backend function (in a Supabase project: a Supabase Edge Function) that keeps the key in the project's secrets, checks that the user is logged in and limits requests per user. Make the frontend call that function instead, and remove the key from the frontend code. Don't show me the key. Then tell me what you changed.",
      pl: "Poprawka bezpieczeństwa: funkcja AI łączy się z API {providerPl} prosto z frontendu, przez co klucz API dostaje każdy odwiedzający. Przenieś wywołanie AI do funkcji backendowej (w projekcie z Supabase: do Supabase Edge Function), która trzyma klucz w sekretach projektu, sprawdza, czy użytkownik jest zalogowany, i ogranicza liczbę zapytań na użytkownika. Niech frontend wywołuje tę funkcję, a klucz usuń z kodu frontendu. Nie pokazuj mi klucza. Potem napisz, co zmieniłeś.",
    },
    agent: {
      en: "Fix a critical security issue: {file}:{line} calls the {provider} API from client-side code, so the API key ends up in the browser bundle. 1) Add a server-side endpoint that fits this project (API route, server action or edge function) and reads the key from a server-only env variable without a public prefix. 2) In that endpoint, require an authenticated user, add per-user rate limiting, validate the input and choose the model on the server. 3) Make the client call that endpoint; remove `dangerouslyAllowBrowser`, the `anthropic-dangerous-direct-browser-access` header, the key and every direct request to the provider from client code (search the repo for these and for the provider's API host). 4) Add the variable name without a value to .env.example and check that .env files are in .gitignore. 5) Build the app and check that the key is gone from the build output with a search that lists only file names (for example grep -rl), so the key is never printed. Do not print the key. Remind me to replace the key because it was exposed.",
      pl: "Napraw krytyczny problem bezpieczeństwa: {file}:{line} wywołuje API {providerPl} z kodu klienta, więc klucz API trafia do paczki dla przeglądarki. 1) Dodaj endpoint po stronie serwera pasujący do tego projektu (endpoint API, server action albo edge function), który czyta klucz ze zmiennej środowiskowej dostępnej tylko na serwerze, bez publicznego prefiksu. 2) W tym endpoincie wymagaj zalogowanego użytkownika, dodaj limit zapytań na użytkownika, sprawdzaj dane wejściowe i wybieraj model po stronie serwera. 3) Niech klient wywołuje ten endpoint; usuń z kodu klienta `dangerouslyAllowBrowser`, nagłówek `anthropic-dangerous-direct-browser-access`, klucz i wszystkie bezpośrednie zapytania do dostawcy (przeszukaj repozytorium pod kątem tych fraz i adresu API dostawcy). 4) Dopisz nazwę zmiennej bez wartości do .env.example i sprawdź, czy pliki .env są w .gitignore. 5) Zbuduj aplikację i sprawdź, czy klucza nie ma w wyniku builda, wyszukiwaniem, które pokazuje tylko nazwy plików (np. grep -rl), żeby klucz nigdy nie został wypisany. Nie wypisuj klucza. Przypomnij mi, żeby wymienić klucz, bo został ujawniony.",
    },
  },
  promptVariants: {
    unsure: {
      generic: {
        en: "{file} (line {line}) calls the {provider} API straight from browser code with an API key. Find out where that key comes from, without printing it. If each user enters their own key in the app, change nothing and tell me. If it's my own key (from an environment variable, a config file or the code), move this AI call to the server: create a server-side endpoint or a serverless/edge function that keeps the key in a server-only environment variable or secret, checks that the user is logged in and limits how many requests each user can make; make the browser code call it, and remove the key from all client-side code. Never print the key. List every file you changed, and if it was my own key, remind me to replace it.",
        pl: "Plik {file} (linia {line}) wywołuje API {providerPl} prosto z kodu przeglądarki, z kluczem API. Ustal, skąd pochodzi ten klucz, nie wypisując go. Jeśli każdy użytkownik wpisuje w aplikacji własny klucz, niczego nie zmieniaj i napisz mi o tym. Jeśli to mój własny klucz (ze zmiennej środowiskowej, pliku konfiguracyjnego albo z kodu), przenieś to wywołanie AI na serwer: utwórz endpoint po stronie serwera albo funkcję serverless/edge, która trzyma klucz w zmiennej środowiskowej lub sekrecie dostępnym tylko na serwerze, sprawdza, czy użytkownik jest zalogowany, i ogranicza liczbę zapytań na użytkownika; niech kod przeglądarki ją wywołuje, a klucz usuń z całego kodu klienta. Nigdy nie wypisuj klucza. Wymień wszystkie zmienione pliki, a jeśli to był mój klucz, przypomnij mi, żeby go wymienić.",
      },
      builder: {
        en: "Security check: the AI feature calls the {provider} API straight from the frontend with an API key. Find out where that key comes from. If each user enters their own key, change nothing and tell me. If it's my own key, move the AI call into a backend function (in a Supabase project: a Supabase Edge Function) that keeps the key in the project's secrets, checks that the user is logged in and limits requests per user, make the frontend call that function, and remove the key from the frontend code. Don't show me the key. Then tell me what you changed.",
        pl: "Sprawdzenie bezpieczeństwa: funkcja AI łączy się z API {providerPl} prosto z frontendu, z kluczem API. Ustal, skąd pochodzi ten klucz. Jeśli każdy użytkownik wpisuje własny klucz, niczego nie zmieniaj i napisz mi o tym. Jeśli to mój własny klucz, przenieś wywołanie AI do funkcji backendowej (w projekcie z Supabase: do Supabase Edge Function), która trzyma klucz w sekretach projektu, sprawdza, czy użytkownik jest zalogowany, i ogranicza liczbę zapytań na użytkownika, niech frontend wywołuje tę funkcję, a klucz usuń z kodu frontendu. Nie pokazuj mi klucza. Potem napisz, co zmieniłeś.",
      },
      agent: {
        en: "{file}:{line} calls the {provider} API from client-side code with an API key, and shipbelt couldn't tell where the key comes from. 1) Trace the key's source without printing it. If each user supplies their own key (typed in and stored on their device), stop and tell me. 2) Otherwise add a server-side endpoint that fits this project (API route, server action or edge function), reads the key from a server-only env variable without a public prefix, requires an authenticated user and adds per-user rate limiting. 3) Make the client call that endpoint, and remove the key and every direct request to the provider from client code. 4) Add the variable name without a value to .env.example and check that .env files are in .gitignore. Do not print the key. If it was my own key, remind me to replace it.",
        pl: "{file}:{line} wywołuje API {providerPl} z kodu klienta z kluczem API, a shipbelt nie potrafił ustalić, skąd pochodzi klucz. 1) Ustal źródło klucza, nie wypisując go. Jeśli każdy użytkownik podaje własny klucz (wpisany i zapisany na jego urządzeniu), przerwij i napisz mi o tym. 2) W przeciwnym razie dodaj endpoint po stronie serwera pasujący do tego projektu (endpoint API, server action albo edge function), który czyta klucz ze zmiennej środowiskowej dostępnej tylko na serwerze, bez publicznego prefiksu, wymaga zalogowanego użytkownika i ma limit zapytań na użytkownika. 3) Niech klient wywołuje ten endpoint; usuń z kodu klienta klucz i wszystkie bezpośrednie zapytania do dostawcy. 4) Dopisz nazwę zmiennej bez wartości do .env.example i sprawdź, czy pliki .env są w .gitignore. Nie wypisuj klucza. Jeśli to był mój klucz, przypomnij mi, żeby go wymienić.",
      },
    },
  },
  references: [
    { label: "OpenAI Node SDK: browser support is off by default (README)", url: "https://github.com/openai/openai-node" },
    { label: "Anthropic TypeScript SDK: browser support is off by default (README)", url: "https://github.com/anthropics/anthropic-sdk-typescript" },
    { label: "OpenAI: Best practices for API key safety", url: "https://help.openai.com/en/articles/5112595-best-practices-for-api-key-safety" },
    { label: "Google: Gemini API key security", url: "https://ai.google.dev/gemini-api/docs/api-key" },
  ],
  check(ctx) {
    const out: Finding[] = [];
    const projects = projectsOf(ctx.files);
    for (const file of ctx.files) {
      if (file.kind === "server" || file.kind === "env") continue;
      if (!CODE_EXT.has(extension(file.path)) || isTestFile(file.path) || TYPES_FILE.test(file.path)) continue;
      out.push(...checkFile(ctx, file, projectOf(file.path, projects)));
    }
    return out;
  },
};
