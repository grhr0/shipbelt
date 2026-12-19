/**
 * Detectors for secrets with a recognisable format. Only formats with a distinctive
 * prefix are included, so a match is almost never a false alarm. Keys that are public
 * by design (Supabase anon/publishable keys, Firebase web API keys, Stripe `pk_`)
 * are deliberately not secrets here.
 */

import { looksSecretName } from "./env.js";

export interface SecretMatch {
  /** Detector id, e.g. `openai`. */
  provider: string;
  /** Human name, e.g. `OpenAI API key`. */
  providerName: string;
  value: string;
  index: number;
}

export interface ProviderInfo {
  /** English name, e.g. `OpenAI API key`. */
  en: string;
  /** Polish name in lower case, e.g. `klucz API OpenAI`. */
  pl: string;
  /**
   * Where to revoke and replace the key. Rule texts put it in parentheses, so it
   * never contains parentheses itself.
   */
  rotateWhere: string;
  /** The same in Polish (product UI labels stay in English, as the user sees them). */
  rotateWherePl: string;
}

export const PROVIDERS: Record<string, ProviderInfo> = {
  openai: { en: "OpenAI API key", pl: "klucz API OpenAI", rotateWhere: "platform.openai.com → API keys", rotateWherePl: "platform.openai.com → API keys" },
  anthropic: { en: "Anthropic API key", pl: "klucz API Anthropic", rotateWhere: "Claude Console → API keys", rotateWherePl: "Claude Console → API keys" },
  openrouter: { en: "OpenRouter API key", pl: "klucz API OpenRouter", rotateWhere: "openrouter.ai → Keys", rotateWherePl: "openrouter.ai → Keys" },
  groq: { en: "Groq API key", pl: "klucz API Groq", rotateWhere: "console.groq.com → API Keys", rotateWherePl: "console.groq.com → API Keys" },
  xai: { en: "xAI API key", pl: "klucz API xAI", rotateWhere: "xAI Console → API Keys", rotateWherePl: "xAI Console → API Keys" },
  huggingface: {
    en: "Hugging Face token",
    pl: "token Hugging Face",
    rotateWhere: "huggingface.co → Settings → Access Tokens",
    rotateWherePl: "huggingface.co → Settings → Access Tokens",
  },
  gemini: {
    en: "Google Gemini API key",
    pl: "klucz API Google Gemini",
    rotateWhere: "Google AI Studio → API keys, or Google Cloud Console → Credentials",
    rotateWherePl: "Google AI Studio → API keys albo Google Cloud Console → Credentials",
  },
  stripe: {
    en: "Stripe secret key",
    pl: "klucz sekretny Stripe",
    // Stripe docs (docs.stripe.com/keys, "Rotate an API key"): choosing "Now" as the
    // expiration deletes the old key at once; any later time keeps a leaked key working.
    rotateWhere: "Stripe Dashboard → Developers → API keys → ⋯ → Rotate key, and set Expiration to Now",
    rotateWherePl: "Stripe Dashboard → Developers → API keys → ⋯ → Rotate key, a w polu Expiration wybierz Now",
  },
  github: {
    en: "GitHub token",
    pl: "token GitHub",
    rotateWhere: "GitHub → Settings → Developer settings → Personal access tokens",
    rotateWherePl: "GitHub → Settings → Developer settings → Personal access tokens",
  },
  aws: {
    en: "AWS access key",
    pl: "klucz dostępu AWS",
    rotateWhere: "AWS IAM → Users → Security credentials → Access keys",
    rotateWherePl: "AWS IAM → Users → Security credentials → Access keys",
  },
  sendgrid: { en: "SendGrid API key", pl: "klucz API SendGrid", rotateWhere: "SendGrid → Settings → API Keys", rotateWherePl: "SendGrid → Settings → API Keys" },
  slack: {
    en: "Slack token",
    pl: "token Slack",
    rotateWhere: "api.slack.com/apps → your app → OAuth & Permissions",
    rotateWherePl: "api.slack.com/apps → Twoja aplikacja → OAuth & Permissions",
  },
  replicate: {
    en: "Replicate API token",
    pl: "token API Replicate",
    rotateWhere: "replicate.com/account/api-tokens",
    rotateWherePl: "replicate.com/account/api-tokens",
  },
  perplexity: {
    en: "Perplexity API key",
    pl: "klucz API Perplexity",
    rotateWhere: "Perplexity API Console → API Keys",
    rotateWherePl: "Perplexity API Console → API Keys",
  },
  resend: { en: "Resend API key", pl: "klucz API Resend", rotateWhere: "resend.com → API Keys", rotateWherePl: "resend.com → API Keys" },
  "private-key": {
    en: "private key",
    pl: "klucz prywatny",
    rotateWhere: "in the service that issued it; for a Firebase service account: Google Cloud Console → IAM → Service accounts → Keys",
    rotateWherePl: "w usłudze, która go wydała; dla konta usługi Firebase: Google Cloud Console → IAM → Service accounts → Keys",
  },
};

/**
 * Template variables describing a provider, for rule texts: {provider}, {providerPl},
 * {rotateWhere} and {rotateWherePl}.
 */
export function providerVars(provider: string): Record<string, string> {
  const info = PROVIDERS[provider];
  return info
    ? { provider: info.en, providerPl: info.pl, rotateWhere: info.rotateWhere, rotateWherePl: info.rotateWherePl }
    : { provider: "secret", providerPl: "sekret", rotateWhere: "the provider's dashboard", rotateWherePl: "panel dostawcy" };
}

interface Detector {
  provider: string;
  providerName: string;
  pattern: RegExp;
  /** Part of the value that should look random (used for the entropy test). */
  body?: (value: string) => string;
  /** Extra condition on the surrounding text. */
  context?: (text: string, index: number, value: string) => boolean;
  /** Skip the generic placeholder and entropy tests (structural formats). */
  structural?: boolean;
  /**
   * The random part must mix upper case, lower case and digits. For short prefixes
   * (`r8_`, `re_`) this keeps identifiers such as `r8_register_save_area_…` out.
   */
  mixed?: boolean;
}

const GEMINI_CONTEXT = /gemini|generativelanguage|googlegenerativeai|google\/genai|googlegenai|genai/i;
/** Names of Google keys that are public by design or belong to other Google products. */
const OTHER_GOOGLE_KEY_NAME = /maps|places|geocod|firebase|recaptcha|youtube|analytics|fcm|messaging/i;
/** The variable or property a value is assigned to: `name = "`, `name: "`, `"name": "`, `NAME=`. */
const ASSIGNED_NAME = /([A-Za-z_$][\w$-]*)["'`]?\s*[:=]\s*["'`]?$/;
/** Lines longer than this are minified bundles, where unrelated modules sit side by side. */
const MINIFIED_LINE = 3000;

/**
 * Whether a Google API key (`AIza…`) belongs to Gemini. Firebase web and Maps keys share
 * the format and are public by design, so the key's own name decides first, then a key
 * inside `initializeApp({…})` is a Firebase config, and only then do Gemini words nearby
 * count, within a short distance in minified bundles.
 */
function geminiContext(text: string, index: number): boolean {
  const before = text.slice(Math.max(0, index - 400), index);
  const name = ASSIGNED_NAME.exec(before.slice(-80))?.[1];
  if (name && GEMINI_CONTEXT.test(name)) return true;
  if (name && OTHER_GOOGLE_KEY_NAME.test(name)) return false;
  if (/initializeApp\s*\(\s*\{[^(){}]*$/.test(before)) return false;
  const lineStart = text.lastIndexOf("\n", index) + 1;
  const lineEnd = text.indexOf("\n", index);
  const minified = (lineEnd === -1 ? text.length : lineEnd) - lineStart > MINIFIED_LINE;
  const [back, ahead] = minified ? [120, 160] : [300, 340];
  return GEMINI_CONTEXT.test(text.slice(Math.max(0, index - back), index + ahead));
}

const DETECTORS: Detector[] = [
  {
    provider: "openai",
    providerName: "OpenAI API key",
    pattern: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}/g,
    body: (v) => v.replace(/^sk-[a-z]+-/, ""),
  },
  {
    provider: "openai",
    providerName: "OpenAI API key",
    pattern: /\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/g,
  },
  {
    provider: "anthropic",
    providerName: "Anthropic API key",
    pattern: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{60,}/g,
    body: (v) => v.replace(/^sk-ant-[a-z]+\d{2}-/, ""),
  },
  {
    provider: "openrouter",
    providerName: "OpenRouter API key",
    pattern: /\bsk-or-v1-[a-f0-9]{64}\b/g,
  },
  {
    provider: "groq",
    providerName: "Groq API key",
    pattern: /\bgsk_[A-Za-z0-9]{48,}\b/g,
  },
  {
    provider: "xai",
    providerName: "xAI API key",
    pattern: /\bxai-[A-Za-z0-9]{70,}\b/g,
  },
  {
    provider: "huggingface",
    providerName: "Hugging Face token",
    pattern: /\bhf_[A-Za-z]{34}\b/g,
  },
  {
    provider: "gemini",
    providerName: "Google Gemini API key",
    // Firebase web keys share this format and are public by design, so a match
    // only counts next to Gemini code or names.
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    context: geminiContext,
  },
  {
    provider: "stripe",
    providerName: "Stripe secret key",
    // Account keys (sk_live_, rk_live_) and organization keys (sk_org_live_ …).
    pattern: /\b(?:sk|rk)_(?:org_)?live_[A-Za-z0-9]{20,}/g,
    body: (v) => v.replace(/^[sr]k_(?:org_)?live_/, ""),
  },
  {
    provider: "github",
    providerName: "GitHub token",
    pattern: /\bgh[pousr]_[A-Za-z0-9]{36}\b/g,
    body: (v) => v.slice(4),
  },
  {
    provider: "github",
    providerName: "GitHub token",
    pattern: /\bgithub_pat_[A-Za-z0-9_]{70,}/g,
    body: (v) => v.slice(11),
  },
  {
    provider: "aws",
    providerName: "AWS access key",
    pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
    body: (v) => v.slice(4),
  },
  {
    provider: "sendgrid",
    providerName: "SendGrid API key",
    pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g,
    body: (v) => v.slice(3),
  },
  {
    provider: "slack",
    providerName: "Slack token",
    pattern: /\bxox[abpr]-(?:\d+-){1,3}[A-Za-z0-9]{10,}/g,
  },
  {
    provider: "replicate",
    providerName: "Replicate API token",
    // Replicate docs: "40-character strings that always start with r8_".
    pattern: /\br8_[A-Za-z0-9_-]{37}(?![A-Za-z0-9_-])/g,
    body: (v) => v.slice(3),
    mixed: true,
  },
  {
    provider: "perplexity",
    providerName: "Perplexity API key",
    // The docs show keys as `pplx-…`; real keys carry about 48 random characters, and the
    // lower bound keeps the docs' own short example (`pplx-1234567890abcdef`) out.
    pattern: /\bpplx-[A-Za-z0-9]{40,}\b/g,
    body: (v) => v.slice(5),
    mixed: true,
  },
  {
    provider: "resend",
    providerName: "Resend API key",
    // `re_` + 8 + `_` + 24 characters, as in the token example of Resend's API reference.
    pattern: /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}\b/g,
    body: (v) => v.slice(3),
    mixed: true,
  },
  {
    provider: "private-key",
    providerName: "private key",
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----(?:\\n|\r?\n|\s)*[A-Za-z0-9+/=\\\r\n\s]{64,}/g,
    structural: true,
    // Base64 has no dots: `MIIEpQ…xiieR. -----END` or `...` is a shortened example from docs.
    context: (text, index, value) => !/^\s*(?:\.|…)/.test(text.slice(index + value.length, index + value.length + 8)),
  },
];

/** Shapes of documentation examples: `xxxxx`, `***`, `...`, `<your-key>`, `00000000`, `1234567`, Django's `django-insecure-`. */
const PLACEHOLDER = /x{5,}|\*{3,}|\.{3}|<|>|django-insecure-|0{8,}|1234567/i;
const PLACEHOLDER_WORDS = "your|example|placeholder|dummy|fake|redacted|change[-_]?me|replace|insert|todo|sample";
/**
 * The words of documentation examples where a word starts or ends (`sk-proj-your-key-here`,
 * `sk_live_CHANGEME…`). Anywhere else they count only in a body that reads like glued words
 * (`51HxxxREPLACEWITHYOURKEY`): a random body has `Todo`, `YOUR` or `fake` in it by chance,
 * in about one key in 10,000.
 */
const EXAMPLE_WORD = new RegExp(PLACEHOLDER_WORDS, "i");
const EXAMPLE_WORD_EDGE = new RegExp(`(?:^|[^a-z0-9])(?:${PLACEHOLDER_WORDS})|(?:${PLACEHOLDER_WORDS})(?:[^a-z0-9]|$)`, "i");

/** Shannon entropy in bits per character. */
export function entropy(value: string): number {
  if (!value) return 0;
  const counts = new Map<string, number>();
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / value.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** True when a value is documentation rather than a real secret. */
export function isPlaceholder(value: string, body = value): boolean {
  if (PLACEHOLDER.test(value) || EXAMPLE_WORD_EDGE.test(value)) return true;
  if (EXAMPLE_WORD.test(value) && classChangeRate(body) < 0.3) return true;
  return entropy(body) < 3.2;
}

const isMixed = (body: string) => /[A-Z]/.test(body) && /[a-z]/.test(body) && /\d/.test(body);

/** All provider-format secrets in a text, except Supabase keys (see `findSupabaseSecrets`). */
export function findProviderSecrets(text: string): SecretMatch[] {
  const out: SecretMatch[] = [];
  for (const d of DETECTORS) {
    d.pattern.lastIndex = 0;
    for (const m of text.matchAll(d.pattern)) {
      const value = m[0];
      const index = m.index ?? 0;
      const body = d.body ? d.body(value) : value;
      if (!d.structural && isPlaceholder(value, body)) continue;
      if (d.mixed && !isMixed(body)) continue;
      if (d.provider === "aws" && value.endsWith("EXAMPLE")) continue;
      if (d.context && !d.context(text, index, value)) continue;
      out.push({ provider: d.provider, providerName: d.providerName, value, index });
    }
  }
  return out.sort((a, b) => a.index - b.index);
}

/** Decode the payload of a JWT, or `null` when it is not a JWT. Works in Node and browsers. */
export function decodeJwtPayload(token: string): Record<string, unknown> | null {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[1]) return null;
  try {
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
    const json = atob(padded);
    const payload = JSON.parse(json) as unknown;
    return payload && typeof payload === "object" ? (payload as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

const JWT = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}/g;
const SB_SECRET = /\bsb_secret_[A-Za-z0-9_-]{20,}/g;

export interface SupabaseKeyMatch {
  /**
   * `secret`: bypasses Row Level Security. `public`: safe to show, i.e. anon/publishable
   * keys and the demo keys of local development.
   */
  type: "secret" | "public";
  format: "sb_secret" | "service_role_jwt" | "anon_jwt" | "sb_publishable";
  value: string;
  index: number;
}

/**
 * Supabase keys in a text, both the secret ones and the public ones. The demo keys of
 * local development (`"iss": "supabase-demo"`) count as public whatever their role: they
 * are published in Supabase's docs, the same for everyone and only work on the
 * developer's machine.
 */
export function findSupabaseKeys(text: string): SupabaseKeyMatch[] {
  const out: SupabaseKeyMatch[] = [];
  SB_SECRET.lastIndex = 0;
  for (const m of text.matchAll(SB_SECRET)) {
    if (isPlaceholder(m[0], m[0].slice(10))) continue;
    out.push({ type: "secret", format: "sb_secret", value: m[0], index: m.index ?? 0 });
  }
  JWT.lastIndex = 0;
  for (const m of text.matchAll(JWT)) {
    const payload = decodeJwtPayload(m[0]);
    if (!payload) continue;
    const role = payload.role;
    // Supabase JWT keys carry "iss": "supabase" (or a project ref) and a role claim.
    if (role === "service_role" || role === "supabase_admin") {
      const type = payload.iss === "supabase-demo" ? "public" : "secret";
      out.push({ type, format: "service_role_jwt", value: m[0], index: m.index ?? 0 });
    } else if (role === "anon") {
      out.push({ type: "public", format: "anon_jwt", value: m[0], index: m.index ?? 0 });
    }
  }
  for (const m of text.matchAll(/\bsb_publishable_[A-Za-z0-9_-]{20,}/g)) {
    out.push({ type: "public", format: "sb_publishable", value: m[0], index: m.index ?? 0 });
  }
  return out.sort((a, b) => a.index - b.index);
}

/** Supabase keys that bypass Row Level Security. */
export function findSupabaseSecrets(text: string): SupabaseKeyMatch[] {
  return findSupabaseKeys(text).filter((k) => k.type === "secret");
}

/** Prefixes that say what a key is without giving anything away: masking shows them in full. */
const KNOWN_PREFIX =
  /^(?:sk-(?:proj|svcacct|admin|ant-[a-z]+\d{2}|or-v1)-|sb_secret_|[sr]k_(?:org_)?live_|whsec_|gh[pousr]_|github_pat_|gsk_|xai-|hf_|SG\.|xox[abpr]-|r8_|pplx-|re_|AKIA|ASIA|eyJ)/;

/** The recognisable start of a key (`sk-proj-`, `sk_live_` …), or "" when it has none. */
export function knownPrefix(value: string): string {
  return KNOWN_PREFIX.exec(value)?.[0] ?? "";
}

/** What to search for to find other copies of a key, without printing it. */
export function searchPrefix(provider: string, value: string): string {
  if (provider === "private-key") return "PRIVATE KEY";
  // Google keys and legacy OpenAI keys start with a short fixed part that masking doesn't need to show.
  return knownPrefix(value) || /^(?:AIza|sk-)/.exec(value)?.[0] || value.slice(0, 4);
}

/**
 * `sk-proj-AbCd…WxYz`: enough to recognise a key, useless to an attacker. Of the part
 * after a known prefix, at most a quarter is shown (never more than 4 + 4 characters),
 * so a short password keeps almost all of its characters hidden.
 */
export function maskSecret(value: string): string {
  const v = value.replace(/\s+/g, " ");
  if (v.startsWith("-----BEGIN")) return v.slice(0, v.indexOf("-----", 10) + 5) + " …";
  const prefix = knownPrefix(v);
  const rest = v.slice(prefix.length);
  const shown = Math.min(4, Math.floor(rest.length / 8));
  if (rest.length < 24) return `${prefix}${rest.slice(0, shown)}…`;
  return `${prefix}${rest.slice(0, shown)}…${rest.slice(-shown)}`;
}

// ---------------------------------------------------------------------------
// Everything that must not be shown in an excerpt
// ---------------------------------------------------------------------------

export interface Span {
  start: number;
  end: number;
  /**
   * Show none of it (`****`): the password of a URL, or a stretch whose start or end
   * belongs to a secret-named value inside it (see `merged`).
   */
  hide?: boolean;
}

/** A span found by a secret-sounding name (`DB_PASSWORD=…`) rather than by what it looks like. */
interface Part extends Span {
  named?: boolean;
}

/** Runs of characters that random keys are made of (base64, base64url, hex). */
const TOKEN = /[A-Za-z0-9+/_-]{20,}={0,2}/g;
/**
 * `scheme://user:password@host`. The password runs to the last `@` of the URL: drivers
 * that split the userinfo there accept a raw `@` in it, and a raw `#`, `/`, `?` or `:`
 * must not end the masking early either, nor a quote that a string can't end at (`ab'cd`).
 * When a URL without a password has an `@` further on, its port and path are masked too:
 * better than showing part of a password.
 */
const URL_PASSWORD =
  /\b[a-z][\w+.-]{0,20}:\/\/[^\s:/?#"'`]{0,256}:((?:[^\s"'`]|["'`](?=[^\s"'`,;)\]}>])){1,512})@(?=[^\s@"'`]*(?:[\s"'`]|$))/gi;
/** The same up to the first `@`, for a URL too long for the pattern above. */
const URL_PASSWORD_SHORT = /\b[a-z][\w+.-]{0,20}:\/\/[^\s:/?#"'`]{0,256}:([^\s@"'`]{1,256})@/gi;
/**
 * A URL that a quoted string starts with (`"postgres://…"`, `'DATABASE_URL=postgres://…'`):
 * its password may hold the other quotes and spaces, up to the last `@` before the closing quote.
 */
const QUOTED_URL_PASSWORD =
  /(["'`])(?:[A-Za-z_][\w.-]{0,63}=)?[a-z][\w+.-]{0,20}:\/\/[^\s:/?#"'`]{0,256}:((?:(?!\1)[^\n]){1,512})@(?=[^\s@"'`]*\1)/gi;
/** A password with spaces in a URL outside quotes (`url: postgres://app:correct horse@db`). */
const SPACED_URL_PASSWORD = /\b[a-z][\w+.-]{0,20}:\/\/[^\s:/?#"'`]{0,256}:([^\s@"'`][^\n@"'`]{0,255}?[ \t][^\n@"'`]{0,255}?)@(?=[^\s@"'`]+(?:[\s"'`]|$))/gi;
/**
 * `localhost:3000/@vite/client`, `registry:5000/app@sha256:…`, `localhost:3000 or me@x.com`:
 * a port followed by a path or by more text, not a password.
 */
const PORT_AND_PATH = /^(?:\d{1,5}|\$\{\w+\})(?:\/|\s)/;
/** `name: "value"`, `"name": 'value'`, `name = \`value\``, `NAME="value"`, bash's `NAME=$'value'`. */
const QUOTED_VALUE = /([A-Za-z_$][\w$.-]{0,63})["'`]?[ \t]*(?:=>|[?+:]?=|:)[ \t]*\$?(["'`])((?:\\.|(?!\2)[^\\\n]){1,500})\2/g;
/** `"DB_PASSWORD=a b c"`: a whole quoted `NAME=value` (shell `set "…"`, Compose lists, connection strings). */
const QUOTED_PAIR = /(["'`])([A-Za-z_][\w.-]{0,63})=((?:(?!\1)[^\n]){1,500})\1/g;
/**
 * A fallback written into the code for a secret-named variable: `process.env.ADMIN_PASSWORD || "…"`,
 * `import.meta.env.X ?? '…'`, `os.environ.get("X") or "…"`, PHP's `getenv("X") ?: "…"`.
 */
const ENV_FALLBACK =
  /(?:\b(?:process|import\.meta)\.env\.([A-Za-z_$][\w$]*)|(?:\b(?:process|import\.meta)\.env\[|\bDeno\.env\.get\(|\bos\.(?:getenv|environ\.get)\(|\bos\.environ\[|\bENV\[|\bgetenv\()[ \t]*["'`]([A-Za-z_][\w.-]{0,63})["'`][ \t]*[\])])[ \t]*(?:\|\||\?\?|\?:|:|\bor\b)[ \t]*(["'`])((?:\\.|(?!\3)[^\\\n]){1,500})\3/g;
/** The default of a read from the environment: `os.getenv("X", "…")`, Ruby's `ENV.fetch("X", "…")`. */
const ENV_DEFAULT = /(?:\bos\.(?:getenv|environ\.(?:get|setdefault))|\bENV\.fetch)\([ \t]*["'`]([A-Za-z_][\w.-]{0,63})["'`][ \t]*,[ \t]*(["'`])((?:\\.|(?!\2)[^\\\n]){1,500})\2/g;
/** `<add key="DbPassword" value="…" />` in .NET config files. */
const ADD_KEY = /<add\b[^<>\n]*?\bkey[ \t]*=[ \t]*(["'])([A-Za-z_][\w.-]{0,63})\1[^<>\n]*?\bvalue[ \t]*=[ \t]*(["'])((?:(?!\3)[^\n]){1,500})\3/gi;
/**
 * `NAME=value` and `name: value` lines of .env, YAML, TOML and INI files, also as YAML list
 * items (`- NAME=value`). The value runs to the end of the line or to a ` #` comment.
 */
const BARE_VALUE = /^\uFEFF?[ \t]*(?:-[ \t]+)?(?:export[ \t]+)?([A-Za-z_][\w.-]{0,63})[ \t]*(?:[?+:]?=|:)[ \t]*([^\s"'`#](?:[^\n]*?[^\s])?)(?=[ \t]+#|[ \t]*$)/gm;
/**
 * `NAME=value` anywhere in a line of those files, Dockerfiles and shell scripts:
 * `ENV A=1 B=2`, `export A=1 B=2`, `ARG A=1`, `A=1 node server.js`,
 * `//registry.npmjs.org/:_authToken=…`. Only the name is consumed, so a pair inside the
 * previous one's value is still found.
 */
const PAIR = /(?<![\w$.-])([A-Za-z_][\w.-]{0,63})=(?=([^\s"'`=>][^\s"'`]*))/g;
/** The same with an environment variable's name in any other file: `"start": "DB_PASSWORD=… node server.js"`. */
const ENV_PAIR = /(?<![\w$.-])([A-Z_][A-Z0-9_]{0,63})=(?=([^\s"'`=>();][^\s"'`();]*))/g;
/** `name: value` inside a YAML flow map: `env: { DB_PASSWORD: … }`. */
const FLOW_PAIR = /(?<=[{,][ \t]*)([A-Za-z_][\w.-]{0,63})[ \t]*:[ \t]+(?=([^\s"'`,{}[\]#](?:[^\n,{}[\]]*[^\s,{}[\]])?))/g;
/** Dockerfile's older `ENV NAME value` form: the value is the rest of the line. */
const DOCKER_ENV = /^\uFEFF?[ \t]*ENV[ \t]+([A-Za-z_][\w.-]{0,63})[ \t]+([^\s=](?:[^\n]*?[^\s])?)[ \t]*$/gim;
/** `<password>…</password>` in XML config (Maven's settings.xml, web.config …). */
const XML_VALUE = /<([A-Za-z_][\w.-]{0,63})(?:[ \t][^<>\n]*)?>[ \t]*(?=([^<>\s](?:[^<>\n]{0,500}[^<>\s])?)[ \t]*<\/\1[ \t]*>)/g;
/** `?token=…` and `&password=…` in URLs, `--password=…` on command lines, in any file. */
const PARAM = /(?:[?&]|;[ \t]*|(?<![\w-])--?)([A-Za-z_][\w.-]{0,63})=(?=([^\s"'`&#]+))/g;
/** Signatures in signed URLs (`?sig=…` of Azure SAS, `X-Amz-Signature=…`): they grant access like a key. */
const SIGNATURE_PARAM = /^(?:sig|signature|x-(?:amz|goog)-(?:signature|credential|security-token))$/i;
/** `--password value`, `--jwt-secret "value"` on command lines (`--password=value` is `PARAM`'s). */
const FLAG_VALUE = /(?<![\w-])--([A-Za-z][\w-]{0,63})[ \t]+(?:"([^"\n]{1,500})"|'([^'\n]{1,500})'|(?=([^\s"'`|&;<>()-][^\s"'`|&;<>()]*)))/g;
/** `curl -u user:password`, `--user=user:password`. */
const USER_FLAG = /(?<![\w-])(?:-u|--user)(?:[ \t]*|=)["']?([^\s:"'`]{1,256}):(?=([^\s"'`]+))/g;
/** `mysql -uroot -p<password>`: MySQL and MariaDB clients take the password glued to `-p`. */
const MYSQL_PASSWORD = /\b(?:mysql\w*|mariadb[\w-]*)\b[^\n|;&]{0,300}?[ \t]-p(?=([^\s"'`]+))/g;
/** A quoted string, its quote in the group before (`QUOTED_VALUE`'s value). */
const QUOTED = String.raw`(["'\`])((?:\\.|(?!\N)[^\\\n]){1,500})\N`;
/** A type in a declaration: `string`, `&'static str`, `Option<String>`, `Optional[str]`, `string | undefined`, `String?`. */
const TYPE = String.raw`&?(?:'static[ \t]+)?[A-Za-z_$][\w$.]*(?:<[\w$., <>|&']{0,60}>|\[[\w$., [\]|]{0,60}\])?(?:\[\])?\??(?:[ \t]*\|[ \t]*[A-Za-z_$][\w$.]*(?:\[\])?)*`;
/**
 * A typed declaration: `apiKey: string = "…"` (TypeScript), `const API_KEY: &str = "…"` (Rust),
 * `let apiKey: String = "…"` (Swift, Kotlin), `API_TOKEN: str = "…"` (Python). `QUOTED_VALUE`
 * would read the type as the name.
 */
const TYPED_VALUE = new RegExp(String.raw`([A-Za-z_$][\w$]{0,63})[?!]?[ \t]*:[ \t]*${TYPE}[ \t]*=[ \t]*${QUOTED.replace(/\\N/g, "\\2")}`, "g");
/** Go's `var apiKey string = "…"`, also a line of a `var ( … )` block. */
const GO_TYPED_VALUE = new RegExp(String.raw`(?:\b(?:var|const)[ \t]+|^[ \t]+)([A-Za-z_]\w{0,63})[ \t]+\*?[A-Za-z_][\w.]*[ \t]*=[ \t]*${QUOTED.replace(/\\N/g, "\\2")}`, "gm");
/** C#'s `public string ClientSecret { get; set; } = "…";`. */
const PROPERTY_VALUE = new RegExp(String.raw`\b([A-Za-z_]\w{0,63})[ \t]*\{[ \t]*(?:get|init)\b[^{}\n]{0,40}\}[ \t]*=[ \t]*${QUOTED.replace(/\\N/g, "\\2")}`, "g");
/** PHP's `define('DB_PASSWORD', '…')`, also WordPress's `define('AUTH_KEY', '…')`. */
const DEFINE_VALUE = new RegExp(String.raw`\bdefine[ \t]*\([ \t]*(["'])([A-Za-z_]\w{0,63})\1[ \t]*,[ \t]*${QUOTED.replace(/\\N/g, "\\3")}`, "gi");
/** SQL's `IDENTIFIED BY '…'` (MySQL, Oracle) and `PASSWORD '…'` (PostgreSQL's `CREATE ROLE … WITH LOGIN PASSWORD '…'`). */
const SQL_PASSWORD =
  /(?:\b[Ii][Dd][Ee][Nn][Tt][Ii][Ff][Ii][Ee][Dd](?:[ \t]+(?:WITH|with)[ \t]+\w+)?[ \t]+(?:BY|by)|\bPASSWORD|\b(?:WITH|LOGIN|ENCRYPTED|with|login|encrypted)[ \t]+password)[ \t]+'((?:[^'\\\n]|''|\\.){1,500})'/g;
/** `.netrc`: `machine host login user password …`, on one line or over several. */
const NETRC_PASSWORD = /\b(?:machine[ \t]+[^\s]{1,256}|default)(?:\s+(?:login|account)[ \t]+[^\s]{1,256}){0,2}\s+password[ \t]+(?=([^\s]{1,500}))/g;
/** Kubernetes' `- name: DB_PASSWORD` followed by `value: …` on the next line. */
const NAME_VALUE_LINES = /\bname:[ \t]*(["']?)([A-Za-z_][\w.-]{0,63})\1[ \t]*\r?\n[ \t]*value:[ \t]*(?:(["'])((?:(?!\3)[^\n]){1,500})\3|(?=([^\s"'`#](?:[^\n]*?[^\s])?)[ \t]*(?:[ \t]#|$)))/gm;
/** Credential words that end a key's name (`apiKey`, `client_secret`, `DB_PASSWORD`, `token`, `basicAuth`). */
const CREDENTIAL_KEY_NAME =
  /(?:^|_)(?:[A-Z0-9]*(?:SECRETS?|PASSWORDS?|PASSWD|PASSPHRASE|CREDENTIALS?|TOKEN)|PWD|PASS|AUTH|(?:API|ACCESS|AUTH|PRIVATE|SECRET|CLIENT|SIGNING|ENCRYPTION|MASTER|ADMIN|SERVICE|LICENSE|WEBHOOK|XI_API)_?KEY)$/;
/** Values that were masked already, by a rule or by an earlier pass. */
const ALREADY_MASKED = /[…•]|^\*+$/;
/**
 * Values that stand for a secret instead of holding one: `${DB_PASSWORD}`, `$DB_PASSWORD`,
 * `$(cat …)`, `${{ secrets.X }}`, `{{ .Values.password }}`, `process.env.X`. A default inside
 * the braces (`${DB_PASSWORD:-…}`) is a value, so it is masked. `$name` counts only in upper
 * case, as environment variables are named: `$uperSecret2024` may well be a password.
 */
const TEMPLATE =
  /^(?:\$\{\{[^{}]*\}\}|\{\{[^{}]*\}\}|\$\{[^{}:=?+-]*\}|\$\{[A-Za-z_]\w*:?\?[^{}]*\}|\$[A-Z_][A-Z0-9_]*|\$\(.*|%\(?[\w.]*\)?s|(?:process|import\.meta|Deno)\.env\b.*|os\.environ\b.*)$/;
/**
 * Placeholders from the docs: `<password>`, `<your-db-password>`, `[YOUR-PASSWORD]`. Only
 * without digits and with a word that says what goes there, so `<Kx9vT2>` is still masked.
 */
const DOC_PLACEHOLDER = /^(?:<[A-Za-z][A-Za-z _.-]{0,40}>|\[[A-Z][A-Z _-]{0,40}\])$/;
const PLACEHOLDER_WORD = /pass|pwd|secret|token|key|your/i;
/** A `${{ … }}`, `{{ … }}` or `${…}` at the start of a value, read whole even with spaces inside. */
const BRACED = /^(?:\$\{\{[^{}\n]*\}\}|\{\{[^{}\n]*\}\}|\$\{[^{}\n]*\})/;
/** A shell or Compose variable with a default: `${DB_PASSWORD:-default}`, `${DB_PASSWORD-default}`. */
const DEFAULT_VALUE = /^(\$\{[A-Za-z_]\w*:?[-=])([^{}]+)\}$/;
/** Words that are never a secret's value: booleans, nulls and YAML's block markers. */
const NOT_A_VALUE = /^(?:true|false|null|nil|none|undefined|~|[|>][+-]?\d*)$/i;
/** A URL, whose password (if any) `URL_PASSWORD` masks. */
const URL_VALUE = /^[a-z][a-z0-9+.-]*:\/\//i;
/** Names of whole URLs (`DATABASE_URL`, `REDIS_URI`, `SENTRY_DSN`): only their password is secret. */
const URL_NAME = /(?:URL|URI|DSN)$/;

/** `secretAccessKey` → `SECRET_ACCESS_KEY`, `xi-api-key` → `XI_API_KEY`. */
function snakeName(name: string): string {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[-.]/g, "_")
    .toUpperCase();
}

/**
 * A key whose value is a secret by its name: a credential word ends it, or env rules call
 * it secret. npm's `_auth` (in .npmrc) holds a user name and password.
 */
function secretKeyName(name: string): boolean {
  const last = name.slice(name.lastIndexOf(".") + 1);
  const snake = snakeName(last);
  return CREDENTIAL_KEY_NAME.test(snake) || looksSecretName(snake) || last === "_auth";
}

/**
 * Upper case, lower case and digits keep changing places in random keys, and seldom in
 * identifiers and paths (`ChatWindow2`, `com/v1beta/models`). Rate of such changes
 * between neighbouring letters or digits.
 */
function classChangeRate(token: string): number {
  const cls = (ch: string) => (ch >= "0" && ch <= "9" ? 0 : ch >= "a" && ch <= "z" ? 1 : ch >= "A" && ch <= "Z" ? 2 : -1);
  let changes = 0;
  for (let i = 1; i < token.length; i++) {
    const a = cls(token[i - 1]!);
    const b = cls(token[i]!);
    if (a !== -1 && b !== -1 && a !== b) changes++;
  }
  return changes / token.length;
}

/** A long token that looks random: an API key, a password hash, a signing secret … */
function looksRandom(token: string): boolean {
  return /\d/.test(token) && /[A-Za-z]/.test(token) && classChangeRate(token) >= 0.3 && entropy(token) >= 3;
}

/** How a file sets values: code, a config format (.env, YAML, INI …) or a shell script (Dockerfile, .sh …). */
type Syntax = "code" | "config" | "shell";

/** A value that stands for a secret instead of holding one (see `TEMPLATE`). */
function isTemplate(value: string): boolean {
  return TEMPLATE.test(value) || (DOC_PLACEHOLDER.test(value) && PLACEHOLDER_WORD.test(value));
}

/** A value that stands for a secret rather than holds one, or was masked already. */
function notSecretValue(value: string): boolean {
  return !value || NOT_A_VALUE.test(value) || ALREADY_MASKED.test(value) || isTemplate(value);
}

function valueSpans(text: string, syntax: Syntax, out: Part[]): void {
  const add = (name: string, value: string, start: number): void => {
    // `${DB_PASSWORD:-…}`: the default after the variable's name is the value.
    const fallback = DEFAULT_VALUE.exec(value);
    if (fallback) return add(name, fallback[2]!, start + fallback[1]!.length);
    if (notSecretValue(value) || !secretKeyName(name)) return;
    // A whole URL stays readable: `URL_PASSWORD` masks its password.
    if (URL_VALUE.test(value) && URL_NAME.test(snakeName(name))) return;
    out.push({ start, end: start + value.length, named: true });
  };
  /** A match whose value is a lookahead group, so it starts where the match ends. A `${{ … }}` there is read whole. */
  const after = (m: RegExpMatchArray, name = m[1]!, value = m[2]!) => {
    const start = (m.index ?? 0) + m[0].length;
    add(name, BRACED.exec(text.slice(start, start + 300))?.[0] ?? value, start);
  };
  /** A match that ends with the value and its closing quote. */
  const quoted = (m: RegExpMatchArray, name: string, value: string) => add(name, value, (m.index ?? 0) + m[0].length - value.length - 1);
  for (const m of text.matchAll(QUOTED_VALUE)) quoted(m, m[1]!, m[3]!);
  for (const m of text.matchAll(QUOTED_PAIR)) quoted(m, m[2]!, m[3]!);
  for (const m of text.matchAll(ENV_FALLBACK)) quoted(m, (m[1] ?? m[2])!, m[4]!);
  for (const m of text.matchAll(ENV_DEFAULT)) quoted(m, m[1]!, m[3]!);
  for (const m of text.matchAll(ADD_KEY)) quoted(m, m[2]!, m[4]!);
  for (const m of text.matchAll(PARAM)) after(m, SIGNATURE_PARAM.test(m[1]!) ? "secret" : m[1]!);
  for (const m of text.matchAll(XML_VALUE)) after(m);
  for (const m of text.matchAll(FLAG_VALUE)) {
    if (m[2] !== undefined || m[3] !== undefined) quoted(m, m[1]!, (m[2] ?? m[3])!);
    else after(m, m[1]!, m[4]!);
  }
  // `docker run -u 1000:1000` is a user and a group, not a password.
  for (const m of text.matchAll(USER_FLAG)) if (!/^\d+$/.test(m[1]!) || !/^\d+$/.test(m[2]!)) after(m, "password");
  for (const m of text.matchAll(MYSQL_PASSWORD)) after(m, "password", m[1]!);
  for (const m of text.matchAll(TYPED_VALUE)) quoted(m, m[1]!, m[3]!);
  for (const m of text.matchAll(GO_TYPED_VALUE)) quoted(m, m[1]!, m[3]!);
  for (const m of text.matchAll(PROPERTY_VALUE)) quoted(m, m[1]!, m[3]!);
  for (const m of text.matchAll(DEFINE_VALUE)) quoted(m, m[2]!, m[4]!);
  for (const m of text.matchAll(SQL_PASSWORD)) quoted(m, "password", m[1]!);
  for (const m of text.matchAll(NETRC_PASSWORD)) after(m, "password", m[1]!);
  for (const m of text.matchAll(NAME_VALUE_LINES)) {
    if (m[4] !== undefined) quoted(m, m[2]!, m[4]);
    else after(m, m[2]!, m[5]!);
  }
  if (syntax === "code") {
    for (const m of text.matchAll(ENV_PAIR)) after(m);
    return;
  }
  for (const m of text.matchAll(PAIR)) after(m);
  if (syntax === "config") for (const m of text.matchAll(FLOW_PAIR)) after(m);
  // In a shell script `A=1 B=2` sets two values; in .env and YAML the value runs to the end of the line.
  for (const re of syntax === "config" ? [BARE_VALUE, DOCKER_ENV] : [DOCKER_ENV]) {
    for (const m of text.matchAll(re)) {
      const value = m[2]!;
      const end = re === BARE_VALUE ? (m.index ?? 0) + m[0].length : (m.index ?? 0) + m[0].lastIndexOf(value) + value.length;
      add(m[1]!, value, end - value.length);
    }
  }
}

/**
 * Merge overlapping spans, so each stretch of text is masked once. A merged stretch is
 * hidden whole when one of its edges belongs to a value found by its name that is not
 * the whole stretch (`export A=x DB_PASSWORD=…` read as one dotenv value): its masked
 * form would otherwise show the start or end of that value.
 */
function merged(spans: Part[]): Span[] {
  const groups: { span: Span; parts: Part[] }[] = [];
  for (const s of [...spans].sort((a, b) => a.start - b.start || b.end - a.end)) {
    const last = groups[groups.length - 1];
    if (last && s.start < last.span.end) {
      last.span.end = Math.max(last.span.end, s.end);
      last.parts.push(s);
    } else groups.push({ span: { start: s.start, end: s.end }, parts: [s] });
  }
  return groups.map(({ span, parts }) => {
    const whole = (p: Part) => p.start === span.start && p.end === span.end;
    const atEdge = (p: Part) => p.start === span.start || p.end === span.end;
    const hide = parts.some((p) => p.hide || (p.named && !whole(p) && atEdge(p)));
    return hide ? { ...span, hide } : span;
  });
}

/** The masked form of one span of a text: `****` for a hidden one, else `maskSecret`. */
export function maskSpan(text: string, span: Span): string {
  return span.hide ? "****" : maskSecret(text.slice(span.start, span.end));
}

export interface SensitiveOptions {
  /**
   * The text comes from an .env file, YAML or a similar config format: bare `NAME=value`
   * and `name: value` pairs hold values, up to the end of the line.
   */
  config?: boolean;
  /**
   * The text comes from a Dockerfile or a shell script: bare `NAME=value` pairs hold
   * values, up to the next space (`ENV A=1 B=2`, `export A=1 B=2`).
   */
  shell?: boolean;
  /** A value that must be masked wherever it appears, whatever it looks like. */
  value?: string;
}

/**
 * Every part of a text that must never be shown in clear: keys in known formats, JWTs,
 * long random tokens (an AWS secret access key next to its AKIA id, a webhook secret),
 * passwords in URLs, and values of secret-named keys (`password: "…"`, `DB_PASSWORD=…`).
 * Errs on the side of masking: an excerpt only needs to show where a problem is.
 */
export function sensitiveSpans(text: string, options: SensitiveOptions = {}): Span[] {
  const spans: Part[] = [];
  const add = (index: number, length: number) => spans.push({ start: index, end: index + length });
  for (const s of findProviderSecrets(text)) add(s.index, s.value.length);
  for (const m of text.matchAll(JWT)) add(m.index ?? 0, m[0].length);
  for (const m of text.matchAll(SB_SECRET)) add(m.index ?? 0, m[0].length);
  for (const m of text.matchAll(TOKEN)) if (looksRandom(m[0])) add(m.index ?? 0, m[0].length);
  const syntax: Syntax = options.config ? "config" : options.shell ? "shell" : "code";
  // Any password counts, even one that reads like a word from the docs (`Summer1234567`) or
  // holds `…`: only templates such as `${DB_PASSWORD}` or `<password>` are left as they are,
  // and `****`, the masked form of a password.
  for (const re of [URL_PASSWORD, URL_PASSWORD_SHORT, QUOTED_URL_PASSWORD, SPACED_URL_PASSWORD]) {
    for (const m of text.matchAll(re)) {
      const password = re === QUOTED_URL_PASSWORD ? m[2]! : m[1]!;
      if (/^\*+$/.test(password) || isTemplate(password) || PORT_AND_PATH.test(password)) continue;
      const start = (m.index ?? 0) + m[0].length - password.length - 1;
      spans.push({ start, end: start + password.length, hide: true });
    }
  }
  valueSpans(text, syntax, spans);
  const value = options.value;
  if (value) for (let i = text.indexOf(value); i !== -1; i = text.indexOf(value, i + value.length)) add(i, value.length);
  return merged(spans);
}

/** A text with every sensitive span replaced by its masked form (see `maskSecret`). */
export function maskSensitive(text: string, options: SensitiveOptions = {}): string {
  let out = "";
  let last = 0;
  for (const span of sensitiveSpans(text, options)) {
    out += text.slice(last, span.start) + maskSpan(text, span);
    last = span.end;
  }
  return out + text.slice(last);
}
