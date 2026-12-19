/** Prefixes that frameworks copy into the JavaScript sent to browsers or mobile devices. */
export const PUBLIC_ENV_PREFIXES = [
  "NEXT_PUBLIC_",
  "VITE_",
  "REACT_APP_",
  "EXPO_PUBLIC_",
  "NUXT_PUBLIC_",
  "PUBLIC_",
  "GATSBY_",
  "VUE_APP_",
] as const;

export function publicPrefixOf(name: string): string | undefined {
  return PUBLIC_ENV_PREFIXES.find((p) => name.startsWith(p));
}

/** `VITE_OPENAI_API_KEY` → `OPENAI_API_KEY` (also for stacked prefixes such as `VITE_PUBLIC_`). */
export function withoutPublicPrefix(name: string): string {
  let rest = name;
  for (let p = publicPrefixOf(rest); p && rest.length > p.length; p = publicPrefixOf(rest)) rest = rest.slice(p.length);
  return rest;
}

export interface EnvEntry {
  name: string;
  value: string;
  /** Offset of the value in the file (of the name when the value is empty). */
  index: number;
  /** Offset of the name. */
  nameIndex: number;
}

/**
 * `NAME=value`, and `NAME: value` as dotenv (which Vite and Next.js use) also reads it. A
 * UTF-8 byte order mark before the first name (PowerShell 5 and Visual Studio write one)
 * doesn't hide that line either.
 */
const LINE = /^\uFEFF?[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.-]*)(?:[ \t]*=[ \t]*|:[ \t]+)(.*)$/;

/**
 * A quoted value starting at `start`, up to its closing quote. Like dotenv (which Vite
 * and Next.js use), the value may run over several lines, which is how private keys and
 * service-account JSON are usually pasted, and a backslash keeps a quote from closing it.
 */
function quotedValue(content: string, start: number): { value: string; end: number } | null {
  const q = content[start];
  if (q !== '"' && q !== "'" && q !== "`") return null;
  // A quote that never closes would make every line after it a rescan: stop after 64 KB.
  const limit = Math.min(content.length, start + 65536);
  for (let i = start + 1; i < limit; i++) {
    if (content[i] === "\\" && content[i + 1] === q) i++;
    else if (content[i] === q) return { value: content.slice(start + 1, i), end: i };
  }
  return null;
}

/** Parse a dotenv file. Quotes are stripped; `#` comments are ignored outside quotes. */
export function parseEnv(content: string): EnvEntry[] {
  const out: EnvEntry[] = [];
  let offset = 0;
  while (offset < content.length) {
    let next = content.indexOf("\n", offset);
    if (next === -1) next = content.length;
    const line = content.slice(offset, next).replace(/\r$/, "");
    const m = LINE.exec(line);
    if (m && !line.trimStart().startsWith("#")) {
      const name = m[1]!;
      const raw = m[2]!;
      const valueStart = offset + line.length - raw.length;
      const nameIndex = offset + line.indexOf(name);
      const quoted = quotedValue(content, valueStart);
      if (quoted) {
        out.push({ name, value: quoted.value, index: valueStart + 1, nameIndex });
        // A multi-line value: carry on after the line with the closing quote.
        const end = content.indexOf("\n", quoted.end);
        next = end === -1 ? content.length : end;
      } else {
        const hash = raw.search(/[ \t]#/);
        out.push({ name, value: (hash === -1 ? raw : raw.slice(0, hash)).trim(), index: valueStart, nameIndex });
      }
    }
    offset = next + 1;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/** Trailing qualifiers that don't change what a variable holds (`…_KEY_PROD`, `…_TOKEN_2`). */
const QUALIFIER = /_(?:PROD|PRODUCTION|DEV|DEVELOPMENT|TEST|TESTING|STAGING|STAGE|LIVE|SANDBOX|PREVIEW|LOCAL|V?\d+)$/;
/**
 * A credential word must end the name: `…_API_KEY` or `…_CLIENTSECRET`, not `…_MAX_TOKENS`,
 * `…_TOKEN_LIMIT` or `…_PASSWORD_MIN_LENGTH`.
 */
const CREDENTIAL_END = /(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|CREDENTIALS?)$|(?:^|_)SERVICE_ROLE$/;
const DB_URL_NAME = /(?:^|_)(?:DATABASE_URL|DB_URL|POSTGRES_URL|MONGODB_URI)(?:_|$)/;
/** Names of names: the key under which a token is stored in localStorage, a cookie or a header. */
const NAME_OF_A_NAME = /(?:^|_)(?:STORAGE|CACHE|COOKIE|HEADER|QUERY|PARAM|FIELD|TOKEN)_KEY$/;
/**
 * Whole words (between underscores) that make a credential secret. Compounds such as
 * `CLIENTSECRET` or `DBPASSWORD` count; `SECRETARY` and `PASSWORDLESS` don't.
 */
const SECRET_WORD = /(?:^|_)(?:[A-Z0-9]*SECRETS?|[A-Z0-9]*PASSWORDS?|PASSWD|PASSPHRASE|SERVICE_ROLE|SERVICE_KEY|PRIVATE_?KEY|ADMIN_KEY|AUTH_TOKEN)(?:_|$)/;
/**
 * An API key or token of a service whose keys are never public (`OPENAI_API_KEY`,
 * `RESEND_KEY`, `AWS_SESSION_TOKEN`, `HF_TOKEN`, `GITHUB_TOKEN`, `TELEGRAM_BOT_TOKEN`).
 */
const SERVICE_CREDENTIAL =
  /(?:^|_)(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|GOOGLE_AI|GROQ|MISTRAL|DEEPSEEK|OPENROUTER|XAI|PERPLEXITY|COHERE|REPLICATE|ELEVENLABS|SENDGRID|RESEND|TWILIO|AWS|HF|HUGGINGFACE|GITHUB|GH|TELEGRAM)_(?:[A-Z0-9]+_)*(?:API|ACCESS|SECRET|AUTH|SESSION)?(?:KEY|TOKEN)$/;
/** Values that are public by design even though the name looks like a key's. */
const PUBLIC_BY_DESIGN =
  /(?:^|_)(?:ANON_KEY|PUBLISHABLE[A-Z0-9]*|PUBLIC_KEY|PK|SITE_KEY|MEASUREMENT_ID|SENTRY_DSN|FIREBASE|MAPBOX|POSTHOG)(?:_|$)/;
/** Endings that mean a secret even for a product whose keys are public by design (`FIREBASE_PRIVATE_KEY`). */
const ALWAYS_SECRET = /(?:^|_)(?:PRIVATE_KEY|SECRET_KEY|SECRET_TOKEN|CLIENT_SECRET|SERVICE_ACCOUNT_KEY|SERVICE_ROLE_KEY)$/;

/**
 * True for variable names like `VITE_OPENAI_API_KEY`, `NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY`
 * or `FIREBASE_PRIVATE_KEY`, and for database URLs. The credential word has to end the
 * name (after qualifiers such as `_PROD`), and words count only whole, so settings such as
 * `VITE_OPENAI_MAX_TOKENS`, `OPENAI_TOKEN_LIMIT`, `SECRETARY_EMAIL`, `PASSWORDLESS_LOGIN`
 * or `KEYCLOAK_REALM` are not secrets.
 */
export function looksSecretName(name: string): boolean {
  let core = withoutPublicPrefix(name.toUpperCase());
  while (QUALIFIER.test(core)) core = core.replace(QUALIFIER, "");
  if (DB_URL_NAME.test(core)) return true;
  if (!CREDENTIAL_END.test(core) || NAME_OF_A_NAME.test(core)) return false;
  if (ALWAYS_SECRET.test(core)) return true;
  return !PUBLIC_BY_DESIGN.test(core) && (SECRET_WORD.test(core) || SERVICE_CREDENTIAL.test(core));
}
