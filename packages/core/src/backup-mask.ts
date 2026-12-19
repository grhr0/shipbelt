/**
 * Backup masking for excerpts (defence in depth).
 *
 * The named rules of `sensitiveSpans` know where secrets sit: provider formats, URL
 * passwords, `NAME=value` pairs with secret-like names, flags, fallbacks … Each review
 * round still found a shape they miss, and the CI log of a public repository is public.
 * So after them, every remaining part of an excerpt that looks like a secret on its own
 * is masked too, whatever surrounds it, the way unknown values are (`maskSecret`).
 *
 * It runs in `excerptAt` (scan.ts), which makes every excerpt: those of the text,
 * Markdown, HTML and JSON reports, of the CLI and of the browser app's scan worker. SARIF
 * results carry no excerpt (only a hash of it, in their fingerprint).
 */

import { entropy, maskSecret, maskSpan, sensitiveSpans, type SensitiveOptions, type Span } from "./secrets.js";

/** Candidate tokens: runs between whitespace, quotes, backticks and `, ; ( ) [ ] { } < >`. */
const TOKEN = /[^\s"'`,;()[\]{}<>]+/g;
/**
 * A quoted string without spaces whose characters would end a token (`"aB3(x;K9]zQ,7p{"`):
 * judged whole, so a password with such symbols isn't cut into pieces too short to judge.
 */
const LITERAL = /(["'`])((?:(?!\1)[^\s\\]|\\\S){12,200})\1/g;
const TOKEN_BREAK = /["'`,;()[\]{}<>]/;
/** What joins the parts of a token (`= : . | / \ %` and the like): a token with one is first judged whole (see `suspiciousWhole`). */
const JOINER = /[=:.|\\/%,;()[\]{}<>"'`]/;
/** Characters nobody sees (zero-width spaces, bidi marks, soft hyphens): left out before judging. */
const INVISIBLE = /\p{Cf}/gu;
/** Operators that code has and random symbols seldom make (`&&`, `||`, `===`, `!=`, `=>`, `?.`, `??`, `++`, `--`, `::`, `->`). */
const CODE_OPERATOR = /&&|\|\||[=!]=|=>|\?[.?]|\+\+|--|::|->/g;
/** An escape of a string or a regular expression (`\x1B`, `\u00C0`, `\u{1F600}`, `\n`, `\t`, `\0`). */
const STRING_ESCAPE = /\\(?:x[\da-fA-F]{2}|u[\da-fA-F]{4}|u\{|[nrt0])/;
/** The symbols of minified expressions. */
const CODE_SYMBOL = /[=?:&|!.,()]/;
/** Apple's strong passwords (Safari, iCloud Keychain): `xxxxxx-xxxxxx-xxxxxx`, with an upper case letter and a digit. */
const APPLE_PASSWORD = /^(?=[^A-Z]*[A-Z])(?=\D*\d)[A-Za-z\d]{6}(?:-[A-Za-z\d]{6}){2}$/;
/**
 * What separates the parts of a token, so `process.env.NEXT_PUBLIC_SUPABASE_URL`, `a:b`,
 * `x=y`, regex alternations (`a|b`) and the escapes of strings (`\n`, `\x3c`, `\u00e9`,
 * `%0A`) stay readable. Slashes come next (see `SLASH`).
 */
const PART_SEPARATOR = /(?:[=:.|]|\\(?:x[\da-fA-F]{2}|u[\da-fA-F]{4}|u\{[\da-fA-F]{1,6}\}|[^]?)|%[\da-fA-F]{2})+/g;
/** Paths are judged segment by segment (`@/components/ChatWindow2`), unless the whole part is base64. */
const SLASH = /\/+/g;
/** A run of base64, which has slashes of its own. */
const BASE64 = /^[A-Za-z0-9+/]{20,}$/;

/** The same in a URL's query and fragment, where `?`, `&` and `#` separate names and values. */
const QUERY_SEPARATOR = /(?:[=:./|?&#;+]|\\[^]?|%[\da-fA-F]{2})+/g;
/** Where a URL starts inside a token (`url=https://…`). */
const URL_START = /[a-z][\w+.-]{0,20}:\/\//i;
/** A file name with an extension that names a type of file, alone or at the end of a path (`assets/index-BkX9a2Lc.js`). */
const FILE_NAME =
  /(?:^|[/\\])[\w@~+$%-]+(?:\.[\w@~+$%-]+)*\.(?:[cm]?[jt]sx?|css|s[ac]ss|less|styl|html?|json5?|map|svg|png|jpe?g|gif|webp|avif|ico|bmp|woff2?|ttf|otf|eot|wasm|mdx?|txt|ya?ml|toml|xml|vue|svelte|astro|py|rb|go|rs|java|kt|php|sql|sh|lock|gz|br|zip|tar|tgz|pdf|mp[34]|webm|wav|ogg)$/i;
/** Text masked already: the `…` and `•` of masked values, the `****` of hidden passwords. */
const MASKED = /[…•]|\*{4}/;
/** Numbers as code writes them: `0x7fffffff`, `1e-12`, `100_000n`. */
const NUMBER = /^[+-]?(?:0[xob][\da-f_]+n?|\d[\d_]*(?:e[+-]?\d+)?n?)$/i;
/** Operators at the edges of a part (`!isActive`, `count++`, `value!`, `#field`): code, not part of a value. */
const EDGE_SYMBOLS = /^[!-#%-,/:-@[-^`{-~]+|[!-#%-,/:-@[-^`{-~]+$/g;

const LOWER = 1;
const UPPER = 2;
const DIGIT = 4;
const SYMBOL = 8;

/** Shortest part that is masked for mixing three kinds of characters. */
export const MIXED_MIN = 12;
/** Shortest part that is masked for its entropy alone (letters and digits). */
export const DENSE_MIN = 20;
/** Shannon entropy, in bits per character, from which such a part counts as random. */
export const DENSE_ENTROPY = 3;
/** Rate of class changes (see `changeRate`) from which a part counts as random rather than a name. */
export const RANDOM_RATE = 0.2;
/** The same for parts shorter than 16 characters, where a name changes class as often as a short random value. */
export const RANDOM_RATE_SHORT = 0.25;
/** Rate of class changes from which a token or string with joiners counts as random (see `suspiciousWhole`). */
export const WHOLE_RATE = 0.3;
/** Rate of class changes below which a piece between operators reads as a name (see `plain`). */
export const PLAIN_RATE = 0.3;

/**
 * Lower case, upper case, digit, symbol, or 0 for what joins words in names (`_`, `-`, `$`)
 * and for characters outside ASCII that are no letters (`→`, `©`, the symbols of HTML entity
 * tables). Letters outside ASCII (`ż`, `É`) count by their case.
 */
function classOf(ch: string): number {
  const c = ch.charCodeAt(0);
  if (c >= 48 && c <= 57) return DIGIT;
  if (c >= 97 && c <= 122) return LOWER;
  if (c >= 65 && c <= 90) return UPPER;
  if (c === 95 || c === 45 || c === 36) return 0;
  if (c < 128) return SYMBOL;
  if (/\p{Lu}/u.test(ch)) return UPPER;
  if (/[\p{L}\p{M}]/u.test(ch)) return LOWER;
  // Digits of other scripts (full-width `３`, Arabic-Indic `٣`) are digits too.
  if (/\p{Nd}/u.test(ch)) return DIGIT;
  return 0;
}

/**
 * How often neighbouring characters change class, per character. The change from an upper
 * case letter to lower case doesn't count: it starts every word of a camelCase name.
 */
export function changeRate(chars: string[]): number {
  let changes = 0;
  for (let i = 1; i < chars.length; i++) {
    const a = classOf(chars[i - 1]!);
    const b = classOf(chars[i]!);
    if (a && b && a !== b && !(a === UPPER && b === LOWER)) changes++;
  }
  return changes / chars.length;
}

/**
 * Whether a part of a token looks like a secret on its own. The heuristic:
 * 1. A candidate has at least 12 characters and mixes three of lower case, upper case,
 *    digits and symbols (anything but `_`, `-` and `$`, which join words in names), or has
 *    at least 20 characters with letters and digits and an entropy of at least 3 bits per
 *    character. Random hex of 20 characters has 3.03 at its 5th percentile, so long hex and
 *    base36 values count, while repetitive strings (`a1a1a1…`) don't. Entropy alone can't
 *    tell names from keys: every two-kind name of 20 or more characters in the corpus below
 *    has 3.5 or more (`require_base64_encoded_import`); step 4 does that.
 * 2. Numbers (`0xFF00FF00AA`, `1e-12`) and masked text (`…`, `••••`, `****`) are none.
 * 3. Names joined by operators are code (`!didWarnForKey`, `nextSegmentId++`,
 *    `copyPublicDir&&r&&pe`, see `joinedByOperators`); operators at the edges don't count.
 * 4. A candidate is masked when its class changes often (`changeRate`): at least 0.2 per
 *    character, 0.25 below 16 characters. camelCase and snake_case names stay below
 *    (`getIdentifierNameOrLiteralValue$1`: 0.15, `didFindChild`: 0.17); random values don't
 *    (base62 about 0.44, hex 0.47, upper case and digits 0.40).
 * 5. A name stays readable even with digits in it (`getS3SignedUrl`, `base64ToUint8Array`,
 *    `gpt4oMiniModel`, see `isName`): words of a readable shape with digit groups between
 *    them or at the end.
 *
 * A token with joiners in it (`= : . / %` and quotes, as in `aB3:x9.Qz7/Kp2=`) is first
 * judged whole (`suspiciousWhole`), so a password with symbols isn't cut into parts too
 * short to judge; a quoted string whose symbols would end a token is judged whole the same
 * way (`LITERAL`).
 *
 * Measured on ordinary code: 0.01 % of the lines of typescript.js, 0.002 % of react-dom's
 * development build and 0.04 % of Vite's chunks change, and 0.3 % of 160-character windows
 * of minified code. Go's standard library is the worst seen: 0.4 % of its lines, because
 * its names are acronyms with digits (`p256CmovznzU64`, `PKCS1WithSHA256`). Integrity
 * hashes, UUIDs, hex digests and base64 blobs are masked too, which is fine: an excerpt
 * only has to show where the problem is. Of random values in a string literal (with the
 * named rules), it masks 98 % of base62 values of 16 characters and 96 % or more of hex,
 * base36 and the usual password generators' values from 14 to 20 characters, 86 to 90 % of
 * values with symbols such as `. : , ( )` (Chrome's, KeePass's, Django's secret keys) and
 * all of Safari's. It can't see a password made of words (`correct-horse-battery-staple`),
 * a value with spaces (WordPress's salts), two kinds of characters shorter than 20, values
 * under 12 characters, or a value split into pieces (`"…" + "…"`) or encoded (`\u0041…`, hex).
 */
export function suspicious(raw: string): boolean {
  // Zero-width and bidi characters between the letters hide nothing from a reader.
  const part = raw.replace(INVISIBLE, "");
  if (part.length < MIXED_MIN || MASKED.test(part)) return false;
  if (APPLE_PASSWORD.test(part)) return true;
  const core = part.replace(EDGE_SYMBOLS, "");
  if (NUMBER.test(core)) return false;
  const chars = [...core];
  const mask = classes(part);
  const mixed = kindsOf(mask) >= 3;
  const dense = part.length >= DENSE_MIN && (mask & (LOWER | UPPER)) !== 0 && (mask & DIGIT) !== 0 && entropy(core) >= DENSE_ENTROPY;
  if (!mixed && !dense) return false;
  // `copyPublicDir&&r&&pe`, `__esModule?e`, `flags&8192&&t`: names and numbers joined by operators.
  if ((mask & SYMBOL) !== 0 && joinedByOperators(core)) return false;
  // `getS3SignedUrl`, `base64ToUint8Array`, `readUInt16BE`: words with digits between them.
  if ((classes(core) & SYMBOL) === 0 && isName(core)) return false;
  return changeRate(chars) >= (chars.length < 16 ? RANDOM_RATE_SHORT : RANDOM_RATE);
}

/** The classes (see `classOf`) of a text's characters, or-ed together. */
function classes(text: string): number {
  let mask = 0;
  for (const ch of text) mask |= classOf(ch);
  return mask;
}

/** How many of lower case, upper case, digits and symbols a class mask has. */
function kindsOf(mask: number): number {
  return (mask & LOWER) + ((mask & UPPER) >> 1) + ((mask & DIGIT) >> 2) + ((mask & SYMBOL) >> 3);
}

/**
 * Whether a token or a quoted string with joiners in it (`.`, `:`, `=`, `/`, `(`, `,` …)
 * looks random as a whole: what a password generator with every symbol makes
 * (`a#K9.x:Q2p&Lm!7z`, Chrome's `Zx9aBc.dKq2Lm7p`). Its parts are often too short to
 * judge one by one. Code, versions and class names don't count: the pieces between their
 * joiners are mostly words, numbers and names (`md:hover:bg-blue-500/50`, `this.state.items2`),
 * and no class changes are counted around a joiner (`React.useState`, `R.a=R.b||R.c`).
 */
export function suspiciousWhole(raw: string): boolean {
  const text = raw.replace(INVISIBLE, "");
  if (text.length < MIXED_MIN || MASKED.test(text)) return false;
  // Minified code with operators (`g!==A||E!==5`; one can be a password's) and escapes of strings (`\x1B[2J`, `\u00C0-\u00D6`, `\n`).
  if ((text.match(CODE_OPERATOR)?.length ?? 0) >= 2 || STRING_ESCAPE.test(text)) return false;
  const core = text.replace(EDGE_SYMBOLS, "");
  if (core.length < MIXED_MIN || NUMBER.test(core) || kindsOf(classes(core)) < 3) return false;
  const pieces = core.split(/[^A-Za-z\d]+/).filter(Boolean);
  const letters = pieces.join("").length;
  if (letters < 8) return false;
  const plainLength = pieces.filter(plainPiece).join("").length;
  if (plainLength * 2 >= letters) return false;
  if (joinedByOperators(core)) return false;
  // Minified code whose symbols are all operators (`n=t===39?kOe:xOe`), not a generator's mix (`#`, `@`, `~`, `[` …).
  const symbols = core.match(/[^A-Za-z\d_$-]/g) ?? [];
  if (symbols.length >= 3 && symbols.filter((ch) => CODE_SYMBOL.test(ch)).length * 5 >= symbols.length * 4) return false;
  return changeRate([...core]) >= WHOLE_RATE;
}

/**
 * A piece between joiners that reads as code: a word, a number, a name (`ContainsES2022`),
 * `md` or `px`, or a long camelCase run without digits (`tIsHidden`).
 */
function plainPiece(piece: string): boolean {
  return (
    WORD.test(piece) ||
    NUMBER.test(piece) ||
    isName(piece) ||
    /^[a-z]{2,3}$/.test(piece) ||
    (NAME_SHAPE.test(piece) && /[A-Z][a-z]{4}/.test(piece)) ||
    (piece.length >= 6 && /[A-Z]/.test(piece) && !/\d/.test(piece) && changeRate([...piece]) < PLAIN_RATE)
  );
}

/** Short words of code without a vowel (`http2ErrCode`, `svgToPng`); other words have one. */
const VOWELLESS =
  /^(?:https?|html|xml|src|dst|ctx|msg|btn|img|cfg|pkg|svg|rgba?|png|jpg|sql|cdn|dns|ssh|tcp|tls|ssl|cms|crm|pdf|csv|tsv|txt|md|js|ts|ws|grpc|rpc|mjs|cjs|kb|mb|gb|nth|fn|cb|px|std|str|len|cmd|fs|cwd|gql|llm|gpt|nr|pr|dl|db|rx|tx|ms|ns|nm|gl|wg)$/i;

/**
 * A name with digits between its words (`getS3SignedUrl`, `uint8ArrayToBase64`,
 * `readUInt16BE`, `TwoFactorAuth2FA`) rather than a random value: it reads as words,
 * acronyms and at most two numbers, none inside a word; at least 40 % of it is lower case
 * and at most 40 % upper case; its words have a vowel and no four consonants in a row; and
 * two words of three letters or more hold 70 % of its letters. Measured on 2,400 such names from TypeScript,
 * react-dom, Go and Node's type definitions, this keeps 109 of the 133 that would be masked
 * readable, and takes about 1 % of random values of 12 characters for names (0.4 % of 16,
 * 0.1 % from 20).
 */
function isName(piece: string): boolean {
  if (!NAME_SHAPE.test(piece)) return false;
  const length = piece.replace(/[_$]/g, "").length;
  if (piece.replace(/[^a-z]/g, "").length * 5 < length * 2 || piece.replace(/[^A-Z]/g, "").length * 5 > length * 2) return false;
  // Digits inside a word are a passphrase's (`Vel7vet`), not a name's (`gpt4oMini`, `useWeb3Modal`).
  if ((piece.match(/\d+/g) ?? []).length > 2 || /[a-z]\d+[a-z]{2}/.test(piece)) return false;
  const words = piece.match(/[A-Z]?[a-z]{2,}/g) ?? [];
  if (!words.every((w) => VOWELLESS.test(w) || (/[aeiouy]/i.test(w) && !/[b-df-hj-np-tv-xz]{4,}/i.test(w)))) return false;
  const long = words.filter((w) => w.length >= 3);
  return long.length >= 2 && long.join("").length * 10 >= piece.replace(/[^A-Za-z]/g, "").length * 7;
}

/** Runs of symbols (as `classOf` counts them) inside a part. */
const SYMBOL_RUN = /[!-#%-,/:-@[-^`{-~]+/;

/** A name or a number between operators: `copyPublicDir`, `r`, `8192`, but not `Kx9` or `vT2q`. */
function plain(piece: string): boolean {
  return NUMBER.test(piece) || changeRate([...piece]) < PLAIN_RATE;
}

/** A word inside a camelCase name: two lower case letters or more (which random letters seldom have), or a common short one (`Id`, `Fs`, `No`). */
const HUMP = "(?:[A-Z]{1,3}[a-z]{2,}|(?:Id|Fs|No|Db|Io|Js|Ts|Ui|Ok|Os|Ip|Is|At|By|To|Of|On|In|Or|If|As|Up|Do|Go|Px|Fn|Cb|Ms|Op))";
/** A word of code of four or more characters (`typeof`, `copyPublicDir`, `__esModule`, `setup-node`, `NODE_ENV`) or a number. */
const WORD = new RegExp(`^(?=.{4})(?:[_$]*[a-z]{2,}(?:${HUMP}|[-_][a-z\\d]+)*|[_$]*${HUMP}+|[A-Z]+(?:_[A-Z\\d]+)*|\\d+)$`);
/** An acronym inside a name: `S3`, `UTF8`, `BE`, `ADD` before `Qconst`. */
const ACRONYM = "[A-Z]{1,5}(?=\\d|[A-Z][a-z]|$)";
/** A name made of words, acronyms and digits: `getS3SignedUrl`, `gpt4oMiniModel`, `X448KeyPairOptions`. */
// Each run of lower case letters or digits is taken whole (`(?![a-z])`), so the pattern can't backtrack far.
const NAME_PIECE = `${HUMP}(?![a-z])|[a-z]+(?![a-z])|\\d+(?!\\d)|${ACRONYM}`;
const NAME_SHAPE = new RegExp(`^[_$]*(?!\\d)(?:${NAME_PIECE})+$`);

/**
 * Minified code: words, short names and numbers joined by operators (`copyPublicDir&&r&&pe`,
 * `__esModule?e`, `flags&8192&&t`). The pieces between the symbols of a random password
 * are no words, and changes of class make its short pieces stand out (`Kx9`).
 */
function joinedByOperators(core: string): boolean {
  const pieces = core.split(SYMBOL_RUN).filter(Boolean);
  const words = pieces.filter((piece) => WORD.test(piece)).join("").length;
  // The words carry it: one word among random pieces of one or two characters (`a#Qwer!7z&K9`) is no code.
  if (words === 0 || words * 5 < pieces.join("").length * 2) return false;
  return pieces.every((piece) => piece.length <= 2 || WORD.test(piece) || NUMBER.test(piece) || (piece.length === 3 && plain(piece)));
}

/**
 * A suspicious run of base64 (`MIIBIjANBgkq…/…+…`) rather than a path (`src/lib/ChatWindow2`,
 * `Zed.app/Contents/MacOS/zed`), which is mostly words or names.
 */
function isBase64(part: string): boolean {
  if (!BASE64.test(part)) return false;
  const pieces = part.split(/[/+]+/);
  const words = pieces.filter((piece) => WORD.test(piece));
  const path = pieces.every((piece) => piece.length <= 3 || plain(piece) || WORD.test(piece) || isName(piece));
  return words.join("").length * 2 < part.length && !path && suspicious(part);
}

/**
 * Push the span `start…end` of `text` when none of the sorted, disjoint `spans` overlaps
 * it. When one does, a named rule masked a piece of the part already (the finding's own
 * value, or a run of base64 inside a password with symbols): its masked form stays as it
 * is, and what is left of the part around it is masked too, unless that is only names and
 * operators (`actions/checkout@` before a commit hash).
 */
function pushUncovered(text: string, spans: readonly Span[], start: number, end: number, out: Span[]): void {
  let lo = 0;
  let hi = spans.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (spans[mid]!.end <= start) lo = mid + 1;
    else hi = mid;
  }
  if (lo >= spans.length || spans[lo]!.start >= end) {
    out.push({ start, end });
    return;
  }
  const gap = (from: number, to: number) => {
    if (from < to && !joinedByOperators(text.slice(from, to))) out.push({ start: from, end: to });
  };
  let at = start;
  for (let i = lo; i < spans.length && spans[i]!.start < end; i++) {
    gap(at, spans[i]!.start);
    at = Math.max(at, spans[i]!.end);
  }
  gap(at, end);
}

/**
 * Spans of `text` that look like secrets on their own (see `suspicious`) and that none of
 * `named` covers. `named` must be sorted and disjoint, as `sensitiveSpans` returns them;
 * so is the result, and it never overlaps them.
 *
 * A quoted string without spaces that holds `, ; ( ) [ ] { } < >` or other quotes, and a
 * token with joiners (`= : . | / \`), are first judged whole (`suspiciousWhole`): a
 * password with such symbols has parts too short to judge. Otherwise each token is split
 * into parts at `= : . \ |` and at the escapes of strings, then paths at `/` unless the
 * part is base64, and judged part by part. A URL is left as it is, apart from its user
 * name and password (when the named rules haven't masked them), long path segments that
 * look random (the token of a webhook URL) and the names and values of its query and
 * fragment. The file name that ends a path (`assets/index-BkX9a2Lc.js`) is left as it is;
 * the folders before it are judged.
 */
export function backupSpans(text: string, named: readonly Span[] = []): Span[] {
  const out: Span[] = [];
  /** Judge the parts of `piece` (at `offset` in the text) between the matches of `separator`. */
  const judge = (piece: string, offset: number, separator: RegExp) => {
    let from = 0;
    const visit = (to: number) => {
      const part = piece.slice(from, to);
      const start = offset + from;
      if (separator === PART_SEPARATOR && part.includes("/") && !isBase64(part)) judge(part, start, SLASH);
      else if (suspicious(part)) pushUncovered(text, named, start, start + part.length, out);
    };
    for (const m of piece.matchAll(separator)) {
      visit(m.index ?? 0);
      from = (m.index ?? 0) + m[0].length;
    }
    visit(piece.length);
  };
  /** Judge a token (or what precedes a file name in it): whole when it has joiners and looks random whole, else part by part. */
  const judgeToken = (token: string, at: number) => {
    if (!JOINER.test(token) || !suspiciousWhole(token)) return judge(token, at, PART_SEPARATOR);
    // The comma or colon that ends a token in code stays readable: `case ssa.O…, ssa.O…:`.
    const end = token.length - (/[,;:]+$/.exec(token)?.[0].length ?? 0);
    pushUncovered(text, named, at, at + end, out);
  };
  // Quoted strings judged whole; the tokens inside them are then left alone.
  const literals: Span[] = [];
  for (const m of text.matchAll(LITERAL)) {
    const content = m[2]!;
    const start = (m.index ?? 0) + 1;
    // A string stands next to code, not to a letter: `"Node10",e[e.Node16=3]="Node16"` holds no string `",e[…]="`.
    const outside = /[\w$]/.test(text[start - 2] ?? "") || /[\w$]/.test(text[start + content.length + 1] ?? "");
    if (outside || content.includes("${") || !TOKEN_BREAK.test(content) || !suspiciousWhole(content)) continue;
    literals.push({ start, end: start + content.length });
    pushUncovered(text, named, start, start + content.length, out);
  }
  let literal = 0;
  for (const m of text.matchAll(TOKEN)) {
    const token = m[0];
    if (token.length < MIXED_MIN) continue;
    const at = m.index ?? 0;
    while (literal < literals.length && literals[literal]!.end <= at) literal++;
    if (literal < literals.length && literals[literal]!.start <= at) continue;
    const url = URL_START.exec(token);
    if (url) {
      judge(token.slice(0, url.index), at, PART_SEPARATOR);
      const authority = url.index + url[0].length;
      const rest = token.slice(authority);
      const hostEnd = rest.search(/[/?#]|$/);
      const userinfo = rest.lastIndexOf("@", hostEnd);
      if (userinfo > 0) judge(rest.slice(0, userinfo), at + authority, PART_SEPARATOR);
      const query = rest.search(/[?#]/);
      const pathEnd = query === -1 ? rest.length : query;
      // The token in a webhook's path (`/hooks/…`, `/with/key/…`); words, slugs and file names stay.
      let segment = at + authority + hostEnd;
      for (const name of rest.slice(hostEnd, pathEnd).split("/")) {
        if (name.length >= DENSE_MIN && !FILE_NAME.test(name) && !isSlug(name) && suspicious(name)) pushUncovered(text, named, segment, segment + name.length, out);
        segment += name.length + 1;
      }
      if (query !== -1) judge(rest.slice(query), at + authority + query, QUERY_SEPARATOR);
      continue;
    }
    const file = FILE_NAME.exec(token);
    if (file) {
      if (file.index > 0) judgeToken(token.slice(0, file.index), at);
      continue;
    }
    judgeToken(token, at);
  }
  return literals.length ? out.sort((a, b) => a.start - b.start) : out;
}

/** A slug of words (`my-first-post-3f2a9c`, `getting_started_guide`) rather than a token. */
function isSlug(segment: string): boolean {
  return segment.split(/[-_]/).filter((piece) => WORD.test(piece)).length >= 2;
}

/** `named` and the backup spans of `text` together, sorted (all of them disjoint). */
export function withBackupSpans(text: string, named: Span[]): Span[] {
  const extra = backupSpans(text, named);
  return extra.length ? [...named, ...extra].sort((a, b) => a.start - b.start) : named;
}

/** `text` with its backup spans masked like other unknown values (`maskSecret`). */
export function maskBackup(text: string): string {
  let out = "";
  let last = 0;
  for (const span of backupSpans(text)) {
    out += text.slice(last, span.start) + maskSecret(text.slice(span.start, span.end));
    last = span.end;
  }
  return out + text.slice(last);
}

/**
 * `text` with everything masked that an excerpt would mask: the named rules
 * (`sensitiveSpans`), then the backup layer. For text from a scanned file that a report
 * shows outside an excerpt, such as the Firebase rule quoted in a finding's message.
 */
export function maskAll(text: string, options: SensitiveOptions = {}): string {
  let out = "";
  let last = 0;
  for (const span of withBackupSpans(text, sensitiveSpans(text, options))) {
    out += text.slice(last, span.start) + maskSpan(text, span);
    last = span.end;
  }
  return out + text.slice(last);
}
