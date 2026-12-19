import type { Finding, Rule, ScanContext, ScannedFile } from "../types.js";

const RULE_ID = "supabase-rls";

/*
 * How this rule reads SQL
 * -----------------------
 * It is not a SQL parser. It masks comments, string contents and the data rows of
 * `COPY … FROM stdin` (same length, so offsets stay valid), then looks for a handful of
 * statements: CREATE TABLE, ALTER TABLE … ENABLE / DISABLE ROW LEVEL SECURITY / RENAME
 * TO / SET SCHEMA, DROP TABLE, CREATE / DROP / ALTER POLICY, GRANT, REVOKE and SET
 * search_path. All .sql files are read together and replayed in path order (Supabase
 * migrations sort by timestamp), so RLS turned on in a later migration counts, RLS turned
 * off later counts too, and a dropped table is forgotten.
 *
 * Exposure: until 2026 Supabase granted the API roles (anon, authenticated) access to
 * every new table in `public`. Since then new tables need an explicit GRANT (new
 * projects from 2026-05-30, all projects from 2026-10-30); older tables keep their
 * grants. A table without RLS is therefore critical only when shipbelt sees that the
 * API can reach it (a GRANT to an API role, or browser code calling `.from("table")`);
 * otherwise it is a warning whose text explains the uncertainty.
 *
 * Whenever the outcome is uncertain the rule stays quiet: RLS turned on through
 * dynamic SQL (EXECUTE '… enable row level security'), grants revoked from the API
 * roles, tables created inside function bodies, SQL of other tools (Prisma, Drizzle,
 * MySQL, SQLite) in projects that show no sign of Supabase, test fixtures.
 *
 * Crafted files must not stall the scan: the masking is a loop (no recursion), every
 * statement is read at most once per keyword and only up to MAX_STATEMENT characters,
 * and no pattern starts with a whitespace run that a huge blanked comment could feed.
 */

// ---------------------------------------------------------------------------
// Masking comments and strings
// ---------------------------------------------------------------------------

export interface MaskedSql {
  /** The text with comments, the contents of string literals and COPY data replaced by spaces. */
  code: string;
  /** Dollar-quoted bodies of functions ([start, end)): they run later, if ever. Sorted, not overlapping. */
  deferred: Array<[number, number]>;
  /** RLS is turned on through dynamic SQL (EXECUTE with a string), so for unknown tables. */
  dynamicRls: boolean;
}

const RLS_ON = /\benable\s+row\s+level\s+security\b/i;
const RLS_SWITCH = /\b(enable|disable)\s+row\s+level\s+security\b/giu;
const IDENT_CHAR = /[\p{L}\p{N}_$]/u;
const DOLLAR_TAG = /^\$(?:[\p{L}_][\p{L}\p{N}_]*)?\$/u;
/** A dollar-quoted body right after `DO` (or `DO LANGUAGE x`) runs immediately. */
const DO_BEFORE = /\bdo(?:\s+language\s+[\p{L}_][\p{L}\p{N}_]*)?\s*$/iu;
/** Real SQL nests dollar quotes a few levels deep; deeper openers are read as plain text. */
const MAX_DOLLAR_DEPTH = 32;
/** `COPY … FROM stdin;` (pg_dump): the lines after it are table data, up to a line `\.`. */
const COPY_FROM_STDIN = /copy\s[^;]{0,2000}?\bfrom\s+stdin\b[^;]{0,500};/iuy;

function isIdentChar(ch: string | undefined): boolean {
  return ch !== undefined && IDENT_CHAR.test(ch);
}

function isSpace(ch: string): boolean {
  return ch === " " || ch === "\n" || ch === "\t" || ch === "\r";
}

function blank(out: string[], from: number, to: number): void {
  for (let i = from; i < to; i++) if (out[i] !== "\n" && out[i] !== "\r") out[i] = " ";
}

/** Just past the line `\.` that ends COPY data, or `end` when there is none. */
function copyDataEnd(src: string, from: number, end: number): number {
  for (let nl = src.indexOf("\n", from); nl !== -1 && nl < end; nl = src.indexOf("\n", nl + 1)) {
    if (src.startsWith("\\.", nl + 1) && /^\r?(?:\n|$)/.test(src.slice(nl + 3, nl + 5))) return nl + 3;
  }
  return end;
}

interface LexState {
  deferred: Array<[number, number]>;
  rlsInString: boolean;
}

/** End of a `'…'` literal starting at `i` (the index of its closing quote, or `end`). */
function stringEnd(src: string, i: number, end: number): number {
  // E'…' strings use backslash escapes; standard strings double the quote.
  const backslash = (src[i - 1] === "e" || src[i - 1] === "E") && !isIdentChar(src[i - 2]);
  let j = i + 1;
  while (j < end) {
    const d = src[j];
    if (backslash && d === "\\") {
      j += 2;
      continue;
    }
    if (d === "'") {
      if (j + 1 < end && src[j + 1] === "'") {
        j += 2;
        continue;
      }
      break;
    }
    j++;
  }
  return Math.min(j, end);
}

/** End of a `/* … *\/` comment starting at `i`. PostgreSQL block comments nest. */
function blockCommentEnd(src: string, i: number, end: number): number {
  let depth = 1;
  let j = i + 2;
  while (j < end && depth > 0) {
    if (src[j] === "/" && src[j + 1] === "*") {
      depth++;
      j += 2;
    } else if (src[j] === "*" && src[j + 1] === "/") {
      depth--;
      j += 2;
    } else j++;
  }
  return Math.min(j, end);
}

/**
 * Mask comments, strings and COPY data. Dollar-quoted bodies are read as SQL too: a stack
 * of the bodies we are in replaces recursion, so deeply nested input can't overflow it.
 */
function lex(src: string, out: string[], state: LexState): void {
  const outer: Array<{ resume: number; end: number }> = [];
  let end = src.length;
  let i = 0;
  let statementStart = true;
  for (;;) {
    if (i >= end) {
      const up = outer.pop();
      if (!up) return;
      i = up.resume;
      end = up.end;
      statementStart = false;
      continue;
    }
    const c = src[i]!;
    const next = i + 1 < end ? src[i + 1] : undefined;
    if (c === "-" && next === "-") {
      let j = src.indexOf("\n", i);
      if (j === -1 || j > end) j = end;
      blank(out, i, j);
      i = j;
      continue;
    }
    if (c === "/" && next === "*") {
      const j = blockCommentEnd(src, i, end);
      blank(out, i, j);
      i = j;
      continue;
    }
    if (c === "'") {
      const j = stringEnd(src, i, end);
      if (RLS_ON.test(src.slice(i + 1, j))) state.rlsInString = true;
      blank(out, i + 1, j);
      i = j + 1;
      statementStart = false;
      continue;
    }
    if (c === '"') {
      // Quoted identifier: kept as it is.
      let j = i + 1;
      while (j < end) {
        if (src[j] === '"') {
          if (j + 1 < end && src[j + 1] === '"') {
            j += 2;
            continue;
          }
          break;
        }
        j++;
      }
      i = Math.min(j, end) + 1;
      statementStart = false;
      continue;
    }
    if (c === "$" && !isIdentChar(src[i - 1])) {
      const tag = DOLLAR_TAG.exec(src.slice(i, i + 80))?.[0];
      if (tag && outer.length < MAX_DOLLAR_DEPTH) {
        const bodyStart = i + tag.length;
        let close = src.indexOf(tag, bodyStart);
        if (close === -1 || close + tag.length > end) close = end;
        if (!DO_BEFORE.test(out.slice(Math.max(0, i - 60), i).join(""))) state.deferred.push([bodyStart, close]);
        outer.push({ resume: Math.min(close + tag.length, end), end });
        end = close;
        i = bodyStart;
        statementStart = false;
        continue;
      }
    }
    if (statementStart && outer.length === 0 && (c === "c" || c === "C") && !isIdentChar(src[i - 1])) {
      COPY_FROM_STDIN.lastIndex = i;
      if (COPY_FROM_STDIN.exec(src)) {
        const dataStart = COPY_FROM_STDIN.lastIndex;
        const dataEnd = copyDataEnd(src, dataStart, end);
        blank(out, dataStart, dataEnd);
        i = dataEnd;
        continue;
      }
    }
    if (c === ";") statementStart = true;
    else if (!isSpace(c)) statementStart = false;
    i++;
  }
}

/** Sorted, non-overlapping ranges covering the same offsets (nested bodies merge into their outer one). */
function mergeRanges(ranges: Array<[number, number]>): Array<[number, number]> {
  const sorted = [...ranges].sort((a, b) => a[0] - b[0]);
  const out: Array<[number, number]> = [];
  for (const [a, b] of sorted) {
    const last = out[out.length - 1];
    if (last && a <= last[1]) last[1] = Math.max(last[1], b);
    else out.push([a, b]);
  }
  return out;
}

/** Mask comments and string contents of a SQL text, keeping every offset. */
export function maskSql(src: string): MaskedSql {
  const out = src.split("");
  const state: LexState = { deferred: [], rlsInString: false };
  lex(src, out, state);
  const code = out.join("");
  return { code, deferred: mergeRanges(state.deferred), dynamicRls: state.rlsInString && /\bexecute\b/i.test(code) };
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

const ID = String.raw`(?:"(?:[^"]|"")+"|[\p{L}_][\p{L}\p{N}_$]*)`;
const QN = String.raw`${ID}(?:\s*\.\s*${ID}){0,2}`;
const ID_PART = /"((?:[^"]|"")+)"|([\p{L}_][\p{L}\p{N}_$]*)/gu;

interface QName {
  schema: string;
  /** Unquoted names are folded to lower case, as PostgreSQL does. */
  name: string;
  quoted: boolean;
  key: string;
}

/** Lookup key. Case-insensitive on purpose: a near miss must not produce a finding. */
function tableKey(schema: string, name: string): string {
  return `${schema.toLowerCase()}\u0000${name.toLowerCase()}`;
}

function policyKey(table: string, policy: string): string {
  return `${table}\u0002${policy.toLowerCase()}`;
}

function parseIdent(raw: string): { text: string; quoted: boolean } {
  const m = /^"((?:[^"]|"")+)"$/.exec(raw.trim());
  return m ? { text: m[1]!.replace(/""/g, '"'), quoted: true } : { text: raw.trim().toLowerCase(), quoted: false };
}

function parseQName(raw: string, defaultSchema: string): QName {
  const parts = [...raw.matchAll(ID_PART)].map((m) =>
    m[1] !== undefined ? { text: m[1].replace(/""/g, '"'), quoted: true } : { text: m[2]!.toLowerCase(), quoted: false },
  );
  const last = parts[parts.length - 1] ?? { text: raw, quoted: false };
  const schema = parts.length >= 2 ? parts[parts.length - 2]!.text.toLowerCase() : defaultSchema;
  return { schema, name: last.text, quoted: last.quoted, key: tableKey(schema, last.text) };
}

const RESERVED = new Set(
  "all analyse analyze and any array as asc asymmetric both case cast check collate column constraint create current_catalog current_date current_role current_time current_timestamp current_user default deferrable desc distinct do else end except false fetch for foreign from grant group having in initially intersect into lateral leading limit localtime localtimestamp not null offset on only or order placing primary references returning select session_user some symmetric system_user table then to trailing true union unique user using variadic when where window with".split(
    " ",
  ),
);

/** The table's name as it can be pasted into SQL, e.g. public.tasks or public."Tasks". */
function sqlName(name: string, quoted: boolean): string {
  const bare = !quoted || (/^[a-z_][a-z0-9_]*$/.test(name) && !RESERVED.has(name));
  return `public.${bare ? name : `"${name.replace(/"/g, '""')}"`}`;
}

// ---------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------

const re = (source: string, flags = "giu") => new RegExp(source, flags);

const CREATE_TABLE = re(
  String.raw`\bcreate\s+(?:(?:global|local)\s+)?(?:(temp|temporary|unlogged)\s+)?table\s+(?:if\s+not\s+exists\s+)?(${QN})`,
);
const ALTER_TABLE = re(String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(${QN})`);
const RENAME_TO = re(String.raw`\brename\s+to\s+(${ID})`, "iu");
const SET_SCHEMA = re(String.raw`\bset\s+schema\s+(${ID})`, "iu");
const DROP_TABLE = re(String.raw`\bdrop\s+table\s+(?:if\s+exists\s+)?`);
const NAME_LIST = re(QN);
const CREATE_POLICY = re(String.raw`\bcreate\s+policy\s+(${ID})\s+on\s+(${QN})`);
const DROP_POLICY = re(String.raw`\bdrop\s+policy\s+(?:if\s+exists\s+)?(${ID})\s+on\s+(${QN})`);
const ALTER_POLICY = re(String.raw`\balter\s+policy\s+(${ID})\s+on\s+(${QN})`);
const REVOKE = re(String.raw`\brevoke\b`);
const GRANT = re(String.raw`\bgrant\b`);
const DEFAULT_PRIVILEGES = re(String.raw`\balter\s+default\s+privileges\b`);
const DEFAULT_PRIVILEGES_AT = /\s*alter\s+default\s+privileges\b/iuy;
const SEARCH_PATH = re(String.raw`\bset\s+(?:(?:session|local)\s+)?search_path\s*(?:to\b|=)`);
const API_ROLES = /\b(?:anon|authenticated)\b/i;
/** Roles that the public (anon) key or a signed-in user's token act as. PUBLIC includes them. */
const API_ROLES_OR_PUBLIC = /\b(?:anon|authenticated|public)\b/i;
/** Privileges that let the API read or change rows. */
const DATA_PRIVILEGES = /\b(?:all|select|insert|update|delete)\b/i;
/** GRANT/REVOKE targets that are not tables. */
const NOT_TABLES = /^(?:all\b|sequences?\b|functions?\b|procedures?\b|routines?\b|schema\b|database\b|domain\b|foreign\b|language\b|large\b|parameter\b|tablespace\b|type\b)/i;
/** All tables in a list of schemas that includes public. */
const ALL_PUBLIC_TABLES = /^all\s+tables\s+in\s+schema\s+(?:[^,]*,\s*)*"?public"?(?:\s*,|\s*$)/i;
/**
 * A Supabase query in browser code: `supabase.from("tasks")`, `.from('tasks')` on a new
 * line, `.from<Task>("tasks")`. Calls on capitalised receivers (Array.from, Buffer.from)
 * are skipped.
 */
const FROM_CALL = /(?<![\w$])(?:([A-Za-z_$][\w$]*)\s*)?\.\s*from\s*(?:<[^<>()\n]*>)?\s*\(\s*(["'`])([^"'`\n]{1,63})\2\s*[,)]/g;

/** Signs that a SQL file was written for Supabase. */
const SUPABASE_MARKER = new RegExp(
  [
    String.raw`"?\bauth"?\s*\.\s*"?(?:uid|jwt|role|email)"?\s*\(`,
    String.raw`"?\bauth"?\s*\.\s*"?users\b`,
    String.raw`"?\bstorage"?\s*\.\s*"?(?:objects|buckets)\b`,
    String.raw`\bservice_role\b`,
    String.raw`\bsupabase_(?:realtime|admin|auth_admin|storage_admin)\b`,
    String.raw`\b(?:to|from)\s+(?:[^;]{0,80}?,\s*)?"?(?:anon|authenticated)\b`,
  ].join("|"),
  "iu",
);
/** SQL written for MySQL, SQLite or SQL Server, not PostgreSQL. */
const OTHER_DIALECT = /`|\bengine\s*=|\bauto_increment\b|\bautoincrement\b|\bidentity\s*\(\s*\d|\bnvarchar\s*\(/i;

const SUPABASE_DIR = /(^|\/)supabase\//;
const ORM_DIR = /(^|\/)(prisma|drizzle)\//;
const TEST_DIR = /(^|\/)(__tests__|__mocks__|__fixtures__|fixtures?|tests?|spec|e2e|examples?)\//;
/** Seed data runs only on local databases (`supabase db reset`): RLS turned off there isn't turned off in production. */
const SEED_FILE = /(^|\/)(?:seeds?\/[^/]*|seed[^/]*\.sql)$/i;

/**
 * No statement this rule reads is longer than this in real SQL; longer ones are read only
 * this far, so a file without semicolons can't make every match read the rest of it.
 */
const MAX_STATEMENT = 65536;

/** Index of the first item of the sorted `list` that is >= `x`. */
function lowerBound(list: readonly number[], x: number): number {
  let lo = 0;
  let hi = list.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (list[mid]! < x) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** One masked SQL file with fast lookups: where statements start and end, deferred bodies, the schema in effect. */
class Sql {
  readonly code: string;
  readonly dynamicRls: boolean;
  private readonly semicolons: number[] = [];
  private readonly deferredStarts: number[];
  private readonly paths: Array<{ index: number; schema: string }>;

  constructor(
    readonly src: string,
    private readonly masked: MaskedSql,
  ) {
    this.code = masked.code;
    this.dynamicRls = masked.dynamicRls;
    for (let i = this.code.indexOf(";"); i !== -1; i = this.code.indexOf(";", i + 1)) this.semicolons.push(i);
    this.deferredStarts = masked.deferred.map(([a]) => a);
    this.paths = this.searchPaths();
  }

  /** Offset of the `;` that ends the statement around `index`, or the end of the text. */
  end(index: number): number {
    const k = lowerBound(this.semicolons, index);
    return k < this.semicolons.length ? this.semicolons[k]! : this.code.length;
  }

  /** Offset where the statement around `index` starts (just past the previous `;`). */
  start(index: number): number {
    const k = lowerBound(this.semicolons, index);
    return k > 0 ? this.semicolons[k - 1]! + 1 : 0;
  }

  /** The masked statement from `from` to its `;`, at most MAX_STATEMENT characters. */
  text(from: number): string {
    return this.code.slice(from, Math.min(this.end(from), from + MAX_STATEMENT));
  }

  inDeferred(index: number): boolean {
    const k = lowerBound(this.deferredStarts, index + 1) - 1;
    return k >= 0 && index < this.masked.deferred[k]![1];
  }

  /** True when the statement around `index` starts with ALTER DEFAULT PRIVILEGES. */
  inDefaultPrivileges(index: number): boolean {
    DEFAULT_PRIVILEGES_AT.lastIndex = this.start(index);
    return DEFAULT_PRIVILEGES_AT.exec(this.code) !== null && DEFAULT_PRIVILEGES_AT.lastIndex <= index;
  }

  /** The schema that unqualified names at `index` belong to. */
  schemaAt(index: number): string {
    let lo = 0;
    let hi = this.paths.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (this.paths[mid]!.index < index) lo = mid + 1;
      else hi = mid;
    }
    return lo > 0 ? this.paths[lo - 1]!.schema : "public";
  }

  /**
   * Matches of `pattern`, at most one per statement: a keyword that comes back inside one
   * statement (`… with grant option`) doesn't start a new one, and crafted input stays linear.
   */
  *firstPerStatement(pattern: RegExp): Generator<RegExpExecArray> {
    let last = -1;
    for (const m of this.code.matchAll(pattern)) {
      const end = this.end(m.index);
      if (end === last) continue;
      last = end;
      yield m;
    }
  }

  /** Statement-level `SET search_path`, in order: decides the schema of unqualified names. */
  private searchPaths(): Array<{ index: number; schema: string }> {
    const out: Array<{ index: number; schema: string }> = [];
    for (const m of this.firstPerStatement(SEARCH_PATH)) {
      // `SET search_path = ''` inside CREATE FUNCTION is a function option, not a session change.
      if (!/^\s*$/.test(this.code.slice(this.start(m.index), m.index))) continue;
      const start = m.index + m[0].length;
      const items = this.src
        .slice(start, Math.min(this.end(start), start + 1000))
        .split(",")
        .map((s) => s.trim().replace(/^['"]|['"]$/g, "").trim().toLowerCase())
        .filter((s) => s !== "$user");
      const first = items[0] ?? "";
      out.push({ index: m.index, schema: first === "public" || first === "default" ? "public" : first || "\u0001" });
    }
    return out;
  }
}

/** Offset of the first ` word ` (whitespace on both sides) at or after `from`, or -1. Linear: one regex step per character. */
function findWord(text: string, word: RegExp, from: number): number {
  word.lastIndex = from;
  return word.exec(text)?.index ?? -1;
}

const WORD_ON = /\son\s/giu;
const WORD_TO = /\sto\s/giu;
const WORD_FROM = /\sfrom\s/giu;

/** `GRANT privileges ON target TO roles`, split at the first ON and the first TO after it. */
function splitGrant(stmt: string): { privileges: string; target: string; roles: string } | null {
  if (!/^grant\s/i.test(stmt)) return null;
  const on = findWord(stmt, WORD_ON, 5);
  if (on === -1) return null;
  const to = findWord(stmt, WORD_TO, on + 3);
  if (to === -1) return null;
  return { privileges: stmt.slice(5, on), target: stmt.slice(on + 3, to).trim(), roles: stmt.slice(to + 3) };
}

/** `REVOKE privileges ON target FROM roles`, split at the first ON and the first FROM after it. */
function splitRevoke(stmt: string): { target: string; roles: string } | null {
  const on = findWord(stmt, WORD_ON, 0);
  if (on === -1) return null;
  const from = findWord(stmt, WORD_FROM, on + 3);
  if (from === -1) return null;
  return { target: stmt.slice(on + 3, from).trim(), roles: stmt.slice(from + 5) };
}

/**
 * The roles after `… ON TABLES TO` (or `FROM`) in ALTER DEFAULT PRIVILEGES, or null. Each
 * candidate ON is checked with an anchored pattern, so a long run of spaces is read once.
 */
function defaultPrivilegeRoles(stmt: string, keyword: "grant" | "revoke"): { privileges: string; roles: string } | null {
  const at = new RegExp(String.raw`\b${keyword}\s`, "iu").exec(stmt);
  if (!at) return null;
  const tail = keyword === "grant" ? /\s*tables\s+to\s/iuy : /\s*tables\s+from\s/iuy;
  for (let on = findWord(stmt, WORD_ON, at.index); on !== -1; on = findWord(stmt, WORD_ON, on + 1)) {
    tail.lastIndex = on + 3;
    if (tail.exec(stmt)) return { privileges: stmt.slice(at.index + keyword.length, on), roles: stmt.slice(tail.lastIndex) };
  }
  return null;
}

/** Index of the parenthesis that closes the one at `open`, or -1. */
function closeParen(text: string, open: number): number {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"') {
      const j = text.indexOf('"', i + 1);
      if (j === -1) return -1;
      i = j;
    } else if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

// ---------------------------------------------------------------------------
// Policies
// ---------------------------------------------------------------------------

/** A USING or WITH CHECK clause. Offsets are relative to the text after `ON table`. */
interface Clause {
  start: number;
  end: number;
  /** The condition, masked. */
  expr: string;
  /** The condition as written (string literals included). */
  raw: string;
}

type Command = "all" | "select" | "insert" | "update" | "delete";

interface PolicyDef {
  restrictive: boolean;
  command: Command;
  roles: string[];
  using?: Clause;
  check?: Clause;
}

/** What CREATE POLICY or ALTER POLICY says, in the order PostgreSQL requires; missing parts are undefined. */
interface PolicyParts {
  restrictive?: boolean;
  command?: Command;
  roles?: string[];
  using?: Clause;
  check?: Clause;
}

/** Parse what follows `CREATE POLICY name ON table` or `ALTER POLICY name ON table`. Null when it isn't understood. */
function parsePolicy(rest: string, raw: string): PolicyParts | null {
  let pos = 0;
  const take = (pattern: RegExp): RegExpExecArray | null => {
    pattern.lastIndex = pos;
    const m = pattern.exec(rest);
    if (m) pos = pattern.lastIndex;
    return m;
  };
  const clause = (pattern: RegExp): Clause | null | undefined => {
    const m = take(pattern);
    if (!m) return undefined;
    const open = pos - 1;
    const close = closeParen(rest, open);
    if (close === -1) return null;
    pos = close + 1;
    return { start: m.index + m[0].search(/\S/), end: close + 1, expr: rest.slice(open + 1, close), raw: raw.slice(open + 1, close) };
  };
  const as = take(/\s*as\s+(permissive|restrictive)\b/iuy);
  const command = take(/\s*for\s+(all|select|insert|update|delete)\b/iuy)?.[1]?.toLowerCase() as Command | undefined;
  const to = take(re(String.raw`\s*to\s+(${ID}(?:\s*,\s*${ID})*)`, "iuy"));
  const using = clause(/\s*using\s*\(/iuy);
  const check = clause(/\s*with\s+check\s*\(/iuy);
  if (using === null || check === null || !/^\s*$/.test(rest.slice(pos))) return null;
  return {
    ...(as ? { restrictive: as[1]!.toLowerCase() === "restrictive" } : {}),
    ...(command ? { command } : {}),
    ...(to ? { roles: [...to[1]!.matchAll(ID_PART)].map((m) => (m[1] ?? m[2]!).toLowerCase()) } : {}),
    ...(using ? { using } : {}),
    ...(check ? { check } : {}),
  };
}

/**
 * Tokens of a condition, so that spacing, case, quoted identifiers and `::text` casts
 * don't matter: `( select "auth"."uid"() ) IS NOT NULL` and `(select auth.uid()) is not null`
 * read the same. String literals come from the raw text, because the masked one is blank.
 */
function tokens(masked: string, raw: string): string[] {
  const out: string[] = [];
  let i = 0;
  while (i < masked.length) {
    const ch = masked[i]!;
    if (isSpace(ch)) {
      i++;
    } else if (ch === "'") {
      const close = masked.indexOf("'", i + 1);
      const j = close === -1 ? masked.length : close + 1;
      out.push(raw.slice(i, j));
      i = j;
    } else if (ch === '"') {
      const close = masked.indexOf('"', i + 1);
      const j = close === -1 ? masked.length : close;
      out.push(masked.slice(i + 1, j).toLowerCase());
      i = j + 1;
    } else if (isIdentChar(ch)) {
      let j = i + 1;
      while (j < masked.length && isIdentChar(masked[j])) j++;
      out.push(masked.slice(i, j).toLowerCase());
      i = j;
    } else if (ch === ":" && masked[i + 1] === ":") {
      out.push("::");
      i += 2;
    } else {
      out.push(ch);
      i++;
    }
  }
  return withoutTextCasts(out);
}

/** Casts to text types change nothing here: `'authenticated'::text`, `::character varying`. */
function withoutTextCasts(list: string[]): string[] {
  const out: string[] = [];
  for (let k = 0; k < list.length; k++) {
    const type = list[k + 1];
    if (list[k] !== "::" || type === undefined) out.push(list[k]!);
    else if (type === "character" && list[k + 2] === "varying") k += 2;
    else if (type === "text" || type === "name" || type === "varchar") k += 1;
    else out.push(list[k]!);
  }
  return out;
}

/** `( ( x ) )` → `x`, but `(a) and (b)` stays as it is. */
function unwrapTokens(list: string[]): string[] {
  let t = list;
  while (t[0] === "(" && t[t.length - 1] === ")") {
    let depth = 0;
    let closesAtEnd = true;
    for (let i = 0; i < t.length; i++) {
      if (t[i] === "(") depth++;
      else if (t[i] === ")") depth--;
      if (depth === 0 && i < t.length - 1) {
        closesAtEnd = false;
        break;
      }
    }
    if (!closesAtEnd) break;
    t = t.slice(1, -1);
  }
  return t;
}

/** The parts of a condition joined by top-level AND. */
function andTerms(list: string[]): string[][] {
  const out: string[][] = [[]];
  let depth = 0;
  for (const t of list) {
    if (t === "(") depth++;
    else if (t === ")") depth--;
    if (depth === 0 && t === "and") out.push([]);
    else out[out.length - 1]!.push(t);
  }
  return out;
}

const canonical = (text: string) => unwrapTokens(tokens(text, text)).join(" ");

/**
 * Conditions that every logged-in user passes, whatever the row: the old dashboard
 * template `auth.role() = 'authenticated'` and `auth.uid() is not null`, in both operand
 * orders and with the `(select …)` wrapper Supabase recommends for speed.
 */
const SIGNED_IN = new Set(
  [
    "auth.uid() is not null",
    "(select auth.uid()) is not null",
    "auth.role() = 'authenticated'",
    "'authenticated' = auth.role()",
    "(select auth.role()) = 'authenticated'",
    "'authenticated' = (select auth.role())",
  ].map(canonical),
);
/** `bucket_id = 'avatars'` in Storage policies (either order, optionally `objects.` or `storage.objects.`). */
const BUCKET_ONLY = /^(?:(?:storage \. )?objects \. )?bucket_id = '([^']{1,63})'$|^'([^']{1,63})' = (?:(?:storage \. )?objects \. )?bucket_id$/;

/** What an open condition checks: nothing about who owns the row or file, at most a login or the bucket. */
interface Openness {
  signedIn: boolean;
  bucket?: string;
}

/**
 * A condition that doesn't check whose row (or file) it is: every part joined by AND is
 * `true`, a login check, or (for Storage USING clauses) the bucket. Anything else, such
 * as an owner check, makes it a real condition and the result null.
 */
function openness(clause: Clause, allowBucket: boolean): Openness | null {
  const terms = andTerms(unwrapTokens(tokens(clause.expr, clause.raw)));
  const result: Openness = { signedIn: false };
  for (const term of terms) {
    const text = unwrapTokens(term).join(" ");
    if (text === "true") continue;
    if (SIGNED_IN.has(text)) {
      result.signedIn = true;
      continue;
    }
    const bucket = allowBucket ? BUCKET_ONLY.exec(text) : null;
    const name = bucket?.[1] ?? bucket?.[2];
    if (name !== undefined && (result.bucket === undefined || result.bucket === name)) {
      result.bucket = name;
      continue;
    }
    return null;
  }
  return result;
}

const WHO = {
  anyone: {
    en: "anyone who opens the app, even without an account,",
    pl: "każdy, kto otworzy aplikację, nawet bez konta,",
  },
  users: {
    en: "any logged-in user (and usually anyone can sign up)",
    pl: "każdy zalogowany użytkownik (a zwykle każdy może założyć konto)",
  },
};

type Effect = "all" | "update" | "delete" | "anyContent";

const EFFECT: Record<Effect, { en: string; pl: string }> = {
  all: { en: "read, change and delete every row", pl: "czytać, zmieniać i usuwać wszystkie wiersze" },
  update: { en: "change every row", pl: "zmieniać wszystkie wiersze" },
  delete: { en: "delete every row", pl: "usuwać wszystkie wiersze" },
  anyContent: {
    en: "save rows with any content, for example in another user's name",
    pl: "zapisywać wiersze z dowolną treścią, np. w imieniu innego użytkownika",
  },
};

const STORAGE_EFFECT: Record<Effect, { en: string; pl: string }> = {
  all: { en: "download, upload, overwrite and delete every file", pl: "pobierać, przesyłać, nadpisywać i usuwać wszystkie pliki" },
  update: { en: "overwrite and move every file", pl: "nadpisywać i przenosić wszystkie pliki" },
  delete: { en: "delete every file", pl: "usuwać wszystkie pliki" },
  anyContent: { en: "upload any file", pl: "przesyłać dowolne pliki" },
};

const CONDITION = {
  true: {
    conditionWhat: "uses the condition true, which every row passes",
    conditionWhatPl: "ma warunek true, który spełnia każdy wiersz",
    condition: "true",
    conditionPl: "true",
  },
  signedIn: {
    conditionWhat:
      "only checks that the user is logged in, not whether the row belongs to them (that's only right if every account may do this, for example when only your team can sign up)",
    conditionWhatPl:
      "sprawdza tylko, czy użytkownik jest zalogowany, a nie, czy wiersz należy do niego (to w porządku tylko wtedy, gdy każde konto może to robić, np. gdy konta zakłada tylko Twój zespół)",
    condition: "only a check that the user is logged in",
    conditionPl: "samo sprawdzenie, czy użytkownik jest zalogowany",
  },
};

/** How a Storage policy's condition falls short, by what it checks. */
function storageCondition(open: Openness): { conditionWhat: string; conditionWhatPl: string } {
  if (open.bucket !== undefined && open.signedIn) {
    return {
      conditionWhat: "only checks the bucket and that the user is logged in, not who owns the file",
      conditionWhatPl: "sprawdza tylko bucket i to, czy użytkownik jest zalogowany, a nie, do kogo należy plik",
    };
  }
  if (open.bucket !== undefined) {
    return { conditionWhat: "only checks the bucket, not who owns the file", conditionWhatPl: "sprawdza tylko bucket, a nie, do kogo należy plik" };
  }
  if (open.signedIn) {
    return {
      conditionWhat: "only checks that the user is logged in, not who owns the file",
      conditionWhatPl: "sprawdza tylko, czy użytkownik jest zalogowany, a nie, do kogo należy plik",
    };
  }
  return { conditionWhat: "uses the condition true, which every file passes", conditionWhatPl: "ma warunek true, który spełnia każdy plik" };
}

interface PolicyHit {
  /** The open clause, to point at. */
  clause: Clause;
  command: string;
  vars: Record<string, string>;
}

/** A policy that lets API users change rows (or Storage files) without checking whose they are, or null. */
function permissiveHit(p: PolicyDef, storage: boolean): PolicyHit | null {
  if (p.restrictive || p.command === "select") return null;
  // No TO clause means PUBLIC, which includes the anon role. Other roles
  // (service_role, postgres, custom roles) can't be used with the public key.
  const anyone = p.roles.length === 0 || p.roles.some((r) => r === "public" || r === "anon");
  const signedInRole = p.roles.length === 0 || p.roles.some((r) => r === "public" || r === "authenticated");
  if (!anyone && !signedInRole) return null;
  // A login check passes only for the authenticated role: anon requests have no user id.
  const fits = (open: Openness | null) => (open && (!open.signedIn || signedInRole) ? open : null);
  const using = p.using && p.command !== "insert" ? fits(openness(p.using, storage)) : null;
  // New rows are judged only by literal true: "logged-in users can add posts" (a login check) and
  // Supabase's own starter, which lets anyone upload avatars with a bucket-only check, stay quiet.
  const checkOpen = p.check && p.command !== "delete" ? openness(p.check, false) : null;
  const check = checkOpen && !checkOpen.signedIn ? checkOpen : null;
  let effect: Effect;
  let clause: Clause;
  let open: Openness;
  if (using && p.using) {
    effect = p.command === "all" ? "all" : p.command === "update" ? "update" : "delete";
    clause = p.using;
    open = using;
  } else if (check && p.check) {
    effect = "anyContent";
    clause = p.check;
    open = check;
  } else return null;
  const who = open.signedIn || !anyone ? WHO.users : WHO.anyone;
  if (!storage) {
    const e = EFFECT[effect];
    return {
      clause,
      command: p.command.toUpperCase(),
      vars: { access: `${who.en} can ${e.en}`, accessPl: `${who.pl} może ${e.pl}`, ...CONDITION[open.signedIn ? "signedIn" : "true"] },
    };
  }
  const e = STORAGE_EFFECT[effect];
  const bucket = open.bucket !== undefined && !/['"\\]/.test(open.bucket) ? open.bucket : undefined;
  const where =
    bucket !== undefined
      ? { en: `in the bucket "${bucket}"`, pl: `w buckecie „${bucket}”` }
      : { en: "in every bucket, private ones included", pl: "we wszystkich bucketach, także prywatnych" };
  return {
    clause,
    command: p.command.toUpperCase(),
    vars: {
      access: `${who.en} can ${e.en} ${where.en}`,
      accessPl: `${who.pl} może ${e.pl} ${where.pl}`,
      bucketSql: bucket !== undefined ? `'${bucket}'` : "'<bucket>'",
      ...storageCondition(open),
    },
  };
}

// ---------------------------------------------------------------------------
// Reading all SQL files together
// ---------------------------------------------------------------------------

/** Where RLS was last switched on or off for a table. */
interface RlsSwitch {
  on: boolean;
  file: ScannedFile;
  index: number;
  length: number;
  table: QName;
}

interface TableState {
  key: string;
  names: Set<string>;
  schema: string;
  name: string;
  quoted: boolean;
  file: ScannedFile;
  index: number;
  length: number;
  /** The API roles got access to it (default privileges when it was created). */
  granted: boolean;
  /** Event number since which the table is in public: a later GRANT ON ALL TABLES covers it. */
  publicSince: number;
  /** RLS switched on or off while the table existed. */
  rls?: RlsSwitch;
}

interface PolicyState {
  table: QName;
  name: string;
  storage: boolean;
  def: PolicyDef;
  finding: Finding | null;
}

type Event =
  | { at: number; type: "create"; table: QName; length: number }
  | { at: number; type: "drop"; key: string }
  | { at: number; type: "rename"; key: string; to: QName }
  /** ALTER TABLE … ENABLE / DISABLE ROW LEVEL SECURITY, at the switch. */
  | { at: number; type: "rls"; table: QName; on: boolean; length: number }
  | { at: number; type: "policy"; key: string; policy: PolicyState }
  /** ALTER POLICY: rename and/or new roles and conditions (`change`), at the statement. */
  | { at: number; type: "alterPolicy"; key: string; table: QName; rename?: string; change?: PolicyParts; length: number }
  | { at: number; type: "unpolicy"; key: string }
  /** GRANT … ON ALL TABLES IN SCHEMA public TO anon/authenticated: tables that exist now. */
  | { at: number; type: "grantAll" }
  /** ALTER DEFAULT PRIVILEGES … GRANT … ON TABLES TO anon/authenticated: tables created later. */
  | { at: number; type: "grantDefault" };

interface Facts {
  revoked: Set<string>;
  /** Tables granted to an API role by name. */
  granted: Set<string>;
  /** Grants were revoked for all tables, or RLS is turned on dynamically: tables can't be judged. */
  unsure: boolean;
  /** Tables created by SQL that isn't otherwise read (other tools' migrations): not dashboard tables. */
  createdElsewhere: Set<string>;
}

function usesSupabase(files: ScannedFile[]): boolean {
  for (const file of files) {
    if (SUPABASE_DIR.test(file.path)) return true;
    if (file.name !== "package.json") continue;
    try {
      const pkg = JSON.parse(file.content) as Record<string, unknown>;
      const deps = {
        ...(pkg.dependencies as Record<string, string> | undefined),
        ...(pkg.devDependencies as Record<string, string> | undefined),
      };
      if (Object.keys(deps).some((d) => d === "supabase" || d.startsWith("@supabase/"))) return true;
    } catch {
      // Not JSON: ignore.
    }
  }
  return false;
}

/**
 * Tables that browser code queries through the Supabase API, with the first file that
 * does. Such a query only works if the API roles can reach the table.
 */
function browserQueries(files: ScannedFile[]): Map<string, string> {
  const out = new Map<string, string>();
  for (const file of files) {
    if ((file.kind !== "client" && file.kind !== "build") || !/supabase/i.test(file.content)) continue;
    for (const m of file.content.matchAll(FROM_CALL)) {
      if (m[1] && /^[A-Z]/.test(m[1])) continue;
      const name = m[3]!.toLowerCase();
      if (!out.has(name)) out.set(name, file.path);
    }
  }
  return out;
}

function isDownMigration(name: string): boolean {
  return name === "down.sql" || name.endsWith(".down.sql") || name.endsWith("_down.sql");
}

type FindingFactory = (
  file: ScannedFile,
  index: number,
  init: Omit<Finding, "file" | "line" | "column" | "excerpt"> & { length?: number },
) => Finding;

const isStorageObjects = (t: QName) => t.schema === "storage" && t.name.toLowerCase() === "objects";

/**
 * The finding for a too-open policy, or null when it is fine. It points at the open clause
 * of CREATE POLICY (`restStart`: where the text after `ON table` starts), or at the whole
 * ALTER POLICY statement that made the policy what it is.
 */
function policyFinding(
  factory: FindingFactory,
  file: ScannedFile,
  place: { restStart: number } | { index: number; length: number },
  state: Omit<PolicyState, "finding">,
): Finding | null {
  const hit = permissiveHit(state.def, state.storage);
  if (!hit) return null;
  const vars: Record<string, string> = { policy: state.name, command: hit.command, ...hit.vars };
  if (!state.storage) Object.assign(vars, { table: state.table.name, tableSql: sqlName(state.table.name, state.table.quoted) });
  const at = "restStart" in place ? { index: place.restStart + hit.clause.start, length: hit.clause.end - hit.clause.start } : place;
  return factory(file, at.index, { ruleId: RULE_ID, severity: "warning", variant: state.storage ? "storage" : "permissive", length: at.length, vars });
}

function collect(file: ScannedFile, sql: Sql, considered: boolean, facts: Facts, factory: FindingFactory): Event[] {
  const { code } = sql;
  const events: Event[] = [];
  if (sql.dynamicRls) facts.unsure = true;
  const disableCounts = considered && !SEED_FILE.test(file.path);

  for (const m of sql.firstPerStatement(ALTER_TABLE)) {
    const table = parseQName(m[1]!, sql.schemaAt(m.index));
    const bodyStart = m.index + m[0].length;
    const body = sql.text(bodyStart);
    // The last switch in the statement wins. RLS turned off inside a function body may never run.
    const switches = [...body.matchAll(RLS_SWITCH)];
    const last = switches[switches.length - 1];
    if (last) {
      const on = last[1]!.toLowerCase() === "enable";
      if (on || (disableCounts && !sql.inDeferred(m.index))) {
        events.push({ at: bodyStart + last.index, type: "rls", table, on, length: last[0].length });
      }
    }
    const rename = RENAME_TO.exec(body);
    if (rename) {
      const to = parseIdent(rename[1]!);
      events.push({ at: m.index, type: "rename", key: table.key, to: { ...table, name: to.text, quoted: to.quoted, key: tableKey(table.schema, to.text) } });
    }
    const move = SET_SCHEMA.exec(body);
    if (move) {
      const schema = parseIdent(move[1]!).text.toLowerCase();
      events.push({ at: m.index, type: "rename", key: table.key, to: { ...table, schema, key: tableKey(schema, table.name) } });
    }
  }

  for (const m of sql.firstPerStatement(DROP_TABLE)) {
    const start = m.index + m[0].length;
    for (const n of sql.text(start).matchAll(NAME_LIST)) {
      if (/^(cascade|restrict)$/i.test(n[0])) continue;
      events.push({ at: m.index, type: "drop", key: parseQName(n[0], sql.schemaAt(m.index)).key });
    }
  }

  for (const m of sql.firstPerStatement(REVOKE)) {
    if (sql.inDefaultPrivileges(m.index)) continue;
    const parts = splitRevoke(sql.text(m.index));
    if (!parts || !API_ROLES.test(parts.roles)) continue;
    if (/^all\s+tables\s+in\s+schema\b/i.test(parts.target)) facts.unsure = true;
    else if (!NOT_TABLES.test(parts.target)) {
      for (const n of parts.target.replace(/^table\s+/i, "").matchAll(NAME_LIST)) facts.revoked.add(parseQName(n[0], sql.schemaAt(m.index)).key);
    }
  }

  // Grants make a finding more certain, so only those that surely run count.
  for (const m of sql.firstPerStatement(GRANT)) {
    if (sql.inDeferred(m.index) || sql.inDefaultPrivileges(m.index)) continue;
    const parts = splitGrant(sql.text(m.index));
    if (!parts || !DATA_PRIVILEGES.test(parts.privileges) || !API_ROLES_OR_PUBLIC.test(parts.roles.replace(/\bwith\s+grant\s+option\b|\bgranted\s+by\b[\s\S]*$/gi, ""))) continue;
    if (/^all\s+tables\s+in\s+schema\b/i.test(parts.target)) {
      if (ALL_PUBLIC_TABLES.test(parts.target)) events.push({ at: m.index, type: "grantAll" });
    } else if (!NOT_TABLES.test(parts.target)) {
      for (const n of parts.target.replace(/^table\s+/i, "").matchAll(NAME_LIST)) facts.granted.add(parseQName(n[0], sql.schemaAt(m.index)).key);
    }
  }

  for (const m of sql.firstPerStatement(DEFAULT_PRIVILEGES)) {
    const stmt = sql.text(m.index);
    const inSchema = /\bin\s+schema\s/iu.exec(stmt);
    if (inSchema) {
      const action = /\s(?:grant|revoke)\b/iu.exec(stmt.slice(inSchema.index));
      const schemas = action ? stmt.slice(inSchema.index + inSchema[0].length, inSchema.index + action.index) : "";
      if (!/(^|,)\s*"?public"?\s*(?=,|$)/i.test(schemas.trim())) continue;
    }
    const revoke = defaultPrivilegeRoles(stmt, "revoke");
    if (revoke && API_ROLES.test(revoke.roles)) facts.unsure = true;
    const grant = defaultPrivilegeRoles(stmt, "grant");
    if (grant && !sql.inDeferred(m.index) && DATA_PRIVILEGES.test(grant.privileges) && API_ROLES_OR_PUBLIC.test(grant.roles)) {
      events.push({ at: m.index, type: "grantDefault" });
    }
  }

  for (const m of sql.firstPerStatement(DROP_POLICY)) {
    const table = parseQName(m[2]!, sql.schemaAt(m.index));
    events.push({ at: m.index, type: "unpolicy", key: policyKey(table.key, parseIdent(m[1]!).text) });
  }

  for (const m of sql.firstPerStatement(ALTER_POLICY)) {
    const table = parseQName(m[2]!, sql.schemaAt(m.index));
    const key = policyKey(table.key, parseIdent(m[1]!).text);
    const restStart = m.index + m[0].length;
    const rest = sql.text(restStart);
    const rename = re(String.raw`^\s*rename\s+to\s+(${ID})\s*$`, "iu").exec(rest);
    const change = rename ? undefined : parsePolicy(rest, sql.src.slice(restStart, restStart + rest.length));
    const understood = rename || (change && !change.command && change.restrictive === undefined && (change.roles || change.using || change.check));
    // From files we don't otherwise read, or when the change isn't understood: forget the policy, as if dropped.
    if (!considered || !understood) {
      events.push({ at: m.index, type: "unpolicy", key });
      continue;
    }
    events.push({
      at: m.index,
      type: "alterPolicy",
      key,
      table,
      ...(rename ? { rename: parseIdent(rename[1]!).text } : {}),
      ...(change ? { change } : {}),
      length: m[0].length,
    });
  }

  for (const m of code.matchAll(CREATE_TABLE)) {
    const temp = m[1]?.toLowerCase();
    if (temp === "temp" || temp === "temporary" || sql.inDeferred(m.index)) continue;
    if (!considered) {
      facts.createdElsewhere.add(parseQName(m[2]!, sql.schemaAt(m.index)).key);
      continue;
    }
    const after = code.slice(m.index + m[0].length, m.index + m[0].length + 40);
    if (/^\s*partition\s+of\b/i.test(after)) continue;
    events.push({ at: m.index, type: "create", table: parseQName(m[2]!, sql.schemaAt(m.index)), length: m[0].length });
  }
  if (!considered) return events;

  for (const m of sql.firstPerStatement(CREATE_POLICY)) {
    if (sql.inDeferred(m.index)) continue;
    const table = parseQName(m[2]!, sql.schemaAt(m.index));
    const storage = isStorageObjects(table);
    if (table.schema !== "public" && !storage) continue;
    const name = parseIdent(m[1]!).text;
    const restStart = m.index + m[0].length;
    const rest = sql.text(restStart);
    const parts = parsePolicy(rest, sql.src.slice(restStart, restStart + rest.length));
    if (!parts) continue;
    const def: PolicyDef = {
      restrictive: parts.restrictive ?? false,
      command: parts.command ?? "all",
      roles: parts.roles ?? [],
      ...(parts.using ? { using: parts.using } : {}),
      ...(parts.check ? { check: parts.check } : {}),
    };
    const state = { table, name, storage, def };
    const finding = policyFinding(factory, file, { restStart }, state);
    events.push({ at: m.index, type: "policy", key: policyKey(table.key, name), policy: { ...state, finding } });
  }

  return events;
}

// ---------------------------------------------------------------------------
// Replaying the files in order
// ---------------------------------------------------------------------------

interface Replay {
  tables: Map<string, TableState>;
  /** Every key a table created in SQL ever had: RLS switches for these are not about dashboard tables. */
  known: Set<string>;
  /** RLS switched for tables that no SQL file had created at that point (dashboard tables, or files out of order). */
  loose: Map<string, RlsSwitch>;
  policies: Map<string, PolicyState>;
}

function replay(perFile: Array<{ file: ScannedFile; events: Event[] }>, factory: FindingFactory): Replay {
  const tables = new Map<string, TableState>();
  const known = new Set<string>();
  const loose = new Map<string, RlsSwitch>();
  const policies = new Map<string, PolicyState>();
  const policiesOf = new Map<string, Set<string>>();
  let grantDefault = false;
  let lastGrantAll = -1;
  let seq = 0;
  for (const { file, events } of perFile) {
    for (const event of events) {
      seq++;
      switch (event.type) {
        case "create": {
          const t = event.table;
          known.add(t.key);
          // `create table if not exists` twice: the first one made the table.
          if (!tables.has(t.key)) {
            tables.set(t.key, {
              key: t.key,
              names: new Set([t.key]),
              schema: t.schema,
              name: t.name,
              quoted: t.quoted,
              file,
              index: event.at,
              length: event.length,
              granted: grantDefault,
              publicSince: t.schema === "public" ? seq : Infinity,
            });
          }
          break;
        }
        case "drop":
          tables.delete(event.key);
          for (const key of policiesOf.get(event.key) ?? []) policies.delete(key);
          policiesOf.delete(event.key);
          // A dropped dashboard table is gone; an earlier enable stays as a hint for files read out of order.
          if (loose.get(event.key)?.on === false) loose.delete(event.key);
          break;
        case "rename": {
          const t = tables.get(event.key);
          if (!t) {
            const switched = loose.get(event.key);
            if (switched) {
              loose.delete(event.key);
              loose.set(event.to.key, { ...switched, table: event.to });
            }
            break;
          }
          tables.delete(event.key);
          Object.assign(t, { key: event.to.key, schema: event.to.schema, name: event.to.name, quoted: event.to.quoted });
          if (t.schema !== "public") t.publicSince = Infinity;
          else if (t.publicSince === Infinity) t.publicSince = seq;
          t.names.add(event.to.key);
          known.add(event.to.key);
          tables.set(t.key, t);
          break;
        }
        case "rls": {
          const state: RlsSwitch = { on: event.on, file, index: event.at, length: event.length, table: event.table };
          const t = tables.get(event.table.key);
          if (t) t.rls = state;
          else loose.set(event.table.key, state);
          break;
        }
        case "policy": {
          policies.set(event.key, event.policy);
          const tableKey = event.policy.table.key;
          if (!policiesOf.has(tableKey)) policiesOf.set(tableKey, new Set());
          policiesOf.get(tableKey)!.add(event.key);
          break;
        }
        case "alterPolicy": {
          const old = policies.get(event.key);
          // A policy created in the dashboard or in SQL we don't read: its command and roles are unknown.
          if (!old) break;
          policies.delete(event.key);
          const name = event.rename ?? old.name;
          const def: PolicyDef = { ...old.def, ...event.change };
          let finding = old.finding;
          if (event.change) finding = policyFinding(factory, file, { index: event.at, length: event.length }, { table: old.table, name, storage: old.storage, def });
          else if (finding) finding = { ...finding, vars: { ...finding.vars, policy: name } };
          const key = policyKey(old.table.key, name);
          policies.set(key, { ...old, name, def, finding });
          policiesOf.get(old.table.key)?.add(key);
          break;
        }
        case "unpolicy":
          policies.delete(event.key);
          break;
        case "grantAll":
          lastGrantAll = seq;
          break;
        case "grantDefault":
          grantDefault = true;
          break;
      }
    }
  }
  for (const t of tables.values()) if (lastGrantAll > t.publicSince) t.granted = true;
  return { tables, known, loose, policies };
}

/** Evidence that the API can reach a table, for the texts; empty when there is none. */
function evidenceVars(name: string, from: string | undefined, granted: boolean): Record<string, string> {
  if (from) {
    return {
      evidence: `your browser code reads it through the Supabase API (.from("${name}") in ${from})`,
      evidencePl: `kod przeglądarki odczytuje ją przez API Supabase (.from("${name}") w pliku ${from})`,
    };
  }
  if (granted) {
    return {
      evidence: "your SQL gives an API role (anon or authenticated) access to it",
      evidencePl: "Twój kod SQL daje do niej dostęp roli API (anon lub authenticated)",
    };
  }
  return {};
}

const NO_ORIGIN = { origin: "", originPl: "" };

const DASHBOARD_ORIGIN = {
  origin: "None of your SQL files creates this table, so it was probably created in the Supabase dashboard. ",
  originPl: "Żaden z Twoich plików SQL nie tworzy tej tabeli, więc pewnie powstała w panelu Supabase. ",
};

/** Findings about tables without RLS: never turned on (at CREATE TABLE) or turned off (at DISABLE). */
function tableFindings(ctx: ScanContext, state: Replay, facts: Facts): Finding[] {
  const out: Finding[] = [];
  let queried: Map<string, string> | undefined;
  const report = (table: QName, granted: boolean, at: { file: ScannedFile; index: number; length: number }, off: boolean, origin: { origin: string; originPl: string }) => {
    queried ??= browserQueries(ctx.files);
    const from = queried.get(table.name.toLowerCase());
    const exposed = Boolean(from || granted);
    const variant = off ? (exposed ? "rls-off" : "rls-off-no-grant") : exposed ? "no-rls" : "no-rls-no-grant";
    out.push(
      ctx.findingAt(at.file, at.index, {
        ruleId: RULE_ID,
        severity: exposed ? "critical" : "warning",
        variant,
        length: at.length,
        vars: { table: table.name, tableSql: sqlName(table.name, table.quoted), ...evidenceVars(table.name, from, granted), ...(off ? origin : {}) },
      }),
    );
  };

  for (const t of state.tables.values()) {
    if (t.schema !== "public" || [...t.names].some((n) => facts.revoked.has(n))) continue;
    // An enable read before the table was created (files out of order, or under an old name) still counts.
    const rls = t.rls ?? ([...t.names].some((n) => state.loose.get(n)?.on) ? { on: true } : undefined);
    if (rls?.on) continue;
    const granted = t.granted || [...t.names].some((n) => facts.granted.has(n));
    const table = { schema: t.schema, name: t.name, quoted: t.quoted, key: t.key };
    if (t.rls) report(table, granted, t.rls, true, NO_ORIGIN);
    else report(table, granted, t, false, NO_ORIGIN);
  }

  for (const [key, off] of state.loose) {
    if (off.on || off.table.schema !== "public" || state.known.has(key) || facts.revoked.has(key)) continue;
    report(off.table, facts.granted.has(key), off, true, facts.createdElsewhere.has(key) ? NO_ORIGIN : DASHBOARD_ORIGIN);
  }
  return out;
}

// ---------------------------------------------------------------------------
// The rule
// ---------------------------------------------------------------------------

const NO_GRANT_IMPACT = {
  en: "If the table was created before that change in an older project, or someone gives the API access to it later, anyone with your project URL and public (anon) key can read, change and delete every row of {table}: then this is critical. Turning RLS on costs nothing and protects the table either way.",
  pl: "Jeśli tabela powstała przed tą zmianą w starszym projekcie albo ktoś później da API dostęp do niej, każdy, kto zna adres projektu i klucz publiczny (anon), może czytać, zmieniać i usuwać wszystkie wiersze tabeli {table}: wtedy to problem krytyczny. Włączenie RLS nic nie kosztuje i chroni tabelę w obu przypadkach.",
};

const RLS_OFF_TITLE = {
  en: "Row Level Security is turned off for table {table}",
  pl: "Row Level Security jest wyłączone dla tabeli {table}",
};

const RLS_OFF_FIX = {
  en: [
    "Turn RLS back on for {table} in a new migration (don't edit migrations that already ran): alter table {tableSql} enable row level security;",
    "If RLS was turned off because the app showed an error like \"new row violates row-level security policy\", fix the policy instead: add one that lets each user reach only their own rows, for example using ((select auth.uid()) = user_id) with the same with check.",
    "If the data is meant to be public (for example a product list), keep RLS on and add a policy that only allows reading: for select to anon, authenticated using (true).",
    "Run the Security Advisor in the Supabase dashboard (Advisors → Security Advisor) or `supabase db advisors`: it shows the current state of every table, including changes made outside your SQL files.",
  ],
  pl: [
    "Włącz z powrotem RLS dla tabeli {table} w nowej migracji (nie zmieniaj migracji, które już zostały wykonane): alter table {tableSql} enable row level security;",
    "Jeśli RLS zostało wyłączone, bo aplikacja pokazywała błąd w rodzaju „new row violates row-level security policy”, popraw zamiast tego zasady: dodaj taką, która daje każdemu użytkownikowi dostęp tylko do jego wierszy, np. using ((select auth.uid()) = user_id) i to samo w with check.",
    "Jeśli dane mają być publiczne (np. lista produktów), zostaw RLS włączone i dodaj zasadę, która pozwala tylko na odczyt: for select to anon, authenticated using (true).",
    "Uruchom Security Advisor w panelu Supabase (Advisors → Security Advisor) albo `supabase db advisors`: pokaże aktualny stan każdej tabeli, także zmiany zrobione poza Twoimi plikami SQL.",
  ],
};

/** The steps of the agent prompt for a table created without RLS, after the sentence that names it. */
const NO_RLS_AGENT_STEPS = {
  en: "1) Add a new migration next to the existing ones (for example in supabase/migrations; don't edit migrations that already ran) with alter table {tableSql} enable row level security;. 2) Add policies for the roles the app uses (anon, authenticated) that limit each user to their own rows, e.g. using ((select auth.uid()) = user_id) with the same with check; use using (true) only for select on data that is meant to be public. 3) Search all .sql files for other tables in the public schema without enable row level security and fix them the same way. 4) Find every query on {table} in the client code and make sure it still works under the new policies. 5) If the Supabase CLI is available, run supabase db advisors; otherwise remind me to open Advisors → Security Advisor in the dashboard, because tables created there are not in the migrations. Never print keys or connection strings.",
  pl: "1) Dodaj nową migrację obok istniejących (np. w supabase/migrations; nie zmieniaj migracji, które już zostały wykonane) z poleceniem alter table {tableSql} enable row level security;. 2) Dodaj zasady dla ról, których używa aplikacja (anon, authenticated), ograniczające każdego użytkownika do jego własnych wierszy, np. using ((select auth.uid()) = user_id) i to samo w with check; using (true) stosuj tylko dla select na danych, które mają być publiczne. 3) Przeszukaj wszystkie pliki .sql pod kątem innych tabel w schemacie public bez enable row level security i popraw je tak samo. 4) Znajdź w kodzie klienta każde zapytanie do tabeli {table} i upewnij się, że działa z nowymi zasadami. 5) Jeśli masz dostęp do Supabase CLI, uruchom supabase db advisors; jeśli nie, przypomnij mi, żeby otworzyć Advisors → Security Advisor w panelu, bo tabel utworzonych tam nie ma w migracjach. Nigdy nie wypisuj kluczy ani danych połączenia z bazą.",
};

const RLS_OFF_PROMPTS = {
  generic: {
    en: "My Supabase project turns off Row Level Security for the table {table} in {file} (line {line}), and no later migration turns it back on. Write a new migration that runs alter table {tableSql} enable row level security; and adds policies so that each user can only read and change their own rows, for example (select auth.uid()) = user_id. If RLS was turned off to get around an error, fix the policy that caused it instead. If the table has no column that says who owns a row, tell me and propose one. If some of its data is meant to be public, allow only reading it. Don't edit old migrations, and don't use the service role or secret key in client code to get around RLS. Never print any keys. Then check every other table in the public schema the same way and list the tables and policies you changed.",
    pl: "Mój projekt Supabase wyłącza Row Level Security dla tabeli {table} w pliku {file} (linia {line}) i żadna późniejsza migracja nie włącza go z powrotem. Napisz nową migrację, która wykona alter table {tableSql} enable row level security; i doda zasady, dzięki którym każdy użytkownik może czytać i zmieniać tylko swoje własne wiersze, np. (select auth.uid()) = user_id. Jeśli RLS zostało wyłączone, żeby obejść jakiś błąd, popraw zamiast tego zasadę, która go powodowała. Jeśli tabela nie ma kolumny, która mówi, do kogo należy wiersz, powiedz mi o tym i zaproponuj taką kolumnę. Jeśli część danych ma być publiczna, pozwól tylko na ich odczyt. Nie zmieniaj starych migracji i nie używaj roli service_role ani klucza sekretnego w kodzie klienta, żeby obejść RLS. Nigdy nie wypisuj żadnych kluczy. Potem sprawdź w ten sam sposób każdą inną tabelę w schemacie public i wymień tabele i zasady, które zmieniłeś.",
  },
  builder: {
    en: "Security fix: Row Level Security is turned off for the table {table} in my Supabase database. Turn it back on and add policies so that each user can only see and change their own rows; data that is meant to be public may be readable by everyone, but not editable. If something stops working, fix the policies instead of turning Row Level Security off again. Check every other table the same way, keep the app working, never show me any keys, and tell me which tables and policies you changed.",
    pl: "Poprawka bezpieczeństwa: w mojej bazie Supabase tabela {table} ma wyłączone Row Level Security. Włącz je z powrotem i dodaj zasady, dzięki którym każdy użytkownik widzi i zmienia tylko swoje wiersze; dane, które mają być publiczne, mogą być do odczytu dla wszystkich, ale bez możliwości zmian. Jeśli coś przestanie działać, popraw zasady zamiast znowu wyłączać Row Level Security. Sprawdź w ten sam sposób każdą inną tabelę, zadbaj, żeby aplikacja dalej działała, nigdy nie pokazuj mi żadnych kluczy i napisz, które tabele i zasady zmieniłeś.",
  },
  agent: {
    en: "Fix a security issue: {file}:{line} turns off Row Level Security for {tableSql} and nothing turns it back on. 1) Add a new migration next to the existing ones (don't edit migrations that already ran) with alter table {tableSql} enable row level security;. 2) Add policies for the roles the app uses (anon, authenticated) that limit each user to their own rows, e.g. using ((select auth.uid()) = user_id) with the same with check; use using (true) only for select on data that is meant to be public. 3) Search all .sql files for other disable row level security statements and for tables without enable row level security, and fix them the same way. 4) Find every query on {table} in the client code and make sure it still works under the new policies. 5) If the Supabase CLI is available, run supabase db advisors; otherwise remind me to open Advisors → Security Advisor in the dashboard. Never print keys or connection strings.",
    pl: "Napraw problem bezpieczeństwa: {file}:{line} wyłącza Row Level Security dla tabeli {tableSql} i nic nie włącza go z powrotem. 1) Dodaj nową migrację obok istniejących (nie zmieniaj migracji, które już zostały wykonane) z poleceniem alter table {tableSql} enable row level security;. 2) Dodaj zasady dla ról, których używa aplikacja (anon, authenticated), ograniczające każdego użytkownika do jego własnych wierszy, np. using ((select auth.uid()) = user_id) i to samo w with check; using (true) stosuj tylko dla select na danych, które mają być publiczne. 3) Przeszukaj wszystkie pliki .sql pod kątem innych poleceń disable row level security i tabel bez enable row level security i popraw je tak samo. 4) Znajdź w kodzie klienta każde zapytanie do tabeli {table} i upewnij się, że działa z nowymi zasadami. 5) Jeśli masz dostęp do Supabase CLI, uruchom supabase db advisors; jeśli nie, przypomnij mi, żeby otworzyć Advisors → Security Advisor w panelu. Nigdy nie wypisuj kluczy ani danych połączenia z bazą.",
  },
};

/**
 * Tables in the public schema of a Supabase project without Row Level Security: never
 * turned on (variant `no-rls`, critical, when the API can surely reach the table;
 * `no-rls-no-grant`, warning, when shipbelt can't tell) or turned off by a migration
 * (`rls-off` / `rls-off-no-grant`, also for tables created in the dashboard). And policies
 * that let API users add, change or delete rows whose owner they don't check: the condition
 * is `true` or only a login check (`permissive`, warning), or, on Storage files, also only
 * the bucket (`storage`, warning). Reads only files: tables and policies created in the
 * Supabase dashboard are invisible, which every text says.
 */
export const supabaseRls: Rule = {
  id: RULE_ID,
  severity: "critical",
  summary: {
    title: {
      en: "Missing or too-open Supabase Row Level Security",
      pl: "Brak Row Level Security albo zbyt otwarte zasady w Supabase",
    },
    description: {
      en: "Reads your project's SQL files (migrations included) and finds tables in the public schema created without Row Level Security or with it turned off later, and policies that let anyone, or anyone who is logged in, add, change or delete rows or Storage files they don't own. A table without RLS that the Supabase API can surely reach is critical; the other cases are warnings. Tables and policies changed only in the Supabase dashboard aren't in your files, so this check can't see them.",
      pl: "Czyta pliki SQL projektu (także migracje) i wyszukuje tabele w schemacie public utworzone bez Row Level Security albo z RLS wyłączonym później, a także zasady (policies), które pozwalają każdemu, albo każdemu zalogowanemu, dodawać, zmieniać lub usuwać cudze wiersze albo pliki w Supabase Storage. Tabela bez RLS, do której API Supabase na pewno ma dostęp, to problem krytyczny; pozostałe przypadki to ostrzeżenia. Tabel i zasad zmienionych tylko w panelu Supabase nie ma w Twoich plikach, więc to sprawdzenie ich nie widzi.",
    },
  },
  text: {
    title: {
      en: "Table {table} has no Row Level Security",
      pl: "Tabela {table} nie ma włączonego Row Level Security",
    },
    what: {
      en: "{file} creates the table {table} in the public schema, and {evidence}, but none of your SQL files turns on Row Level Security (RLS) for it. RLS is the switch that makes Supabase check who is asking before it returns or changes a row; policies (create policy) only work once it is on. shipbelt reads only the SQL files in your project: if RLS for this table was turned on in the Supabase dashboard, shipbelt can't see that, so check the table there.",
      pl: "Plik {file} tworzy tabelę {table} w schemacie public i {evidencePl}, ale żaden z Twoich plików SQL nie włącza dla niej Row Level Security (RLS). RLS to przełącznik, dzięki któremu Supabase sprawdza, kto pyta, zanim zwróci lub zmieni wiersz; zasady dostępu (create policy) działają dopiero wtedy, gdy jest włączony. shipbelt czyta tylko pliki SQL z Twojego projektu: jeśli RLS dla tej tabeli zostało włączone w panelu Supabase, shipbelt tego nie widzi, więc sprawdź tabelę tam.",
    },
    impact: {
      en: "Anyone who has your project URL and public (anon) key, both of which are in the code your app sends to every visitor, can read, change and delete every row of {table}; at most they have to sign up first. Real apps have leaked this way: a 2025 vulnerability record (CVE-2025-48757, disputed by Lovable) describes Lovable-generated sites whose insufficient Row Level Security let attackers without an account read and write database tables, and in early 2026 Wiz found the Moltbook database open to anyone because RLS was missing, exposing 1.5 million API tokens and 35,000 email addresses.",
      pl: "Każdy, kto zna adres projektu i klucz publiczny (anon), a obie te wartości są w kodzie, który aplikacja wysyła każdemu odwiedzającemu, może czytać, zmieniać i usuwać wszystkie wiersze tabeli {table}; co najwyżej musi najpierw założyć konto. Tak wyciekały dane prawdziwych aplikacji: zgłoszenie podatności z 2025 roku (CVE-2025-48757, kwestionowane przez Lovable) opisuje strony wygenerowane w Lovable, w których niewystarczające Row Level Security pozwalało osobom bez konta czytać i zapisywać tabele w bazie, a na początku 2026 roku Wiz odkrył, że baza Moltbook była otwarta dla każdego, bo brakowało w niej RLS; wyciekło 1,5 mln tokenów API i 35 000 adresów e-mail.",
    },
    fix: {
      en: [
        "Turn on RLS for {table} in a new migration (don't edit migrations that already ran): alter table {tableSql} enable row level security;",
        "Add policies that say who may do what, usually so that each user can reach only their own rows, for example using ((select auth.uid()) = user_id). Until you add them, the API returns nothing from this table: that's safe, but parts of your app may stop working.",
        "If the data is meant to be public (for example a product list), still turn RLS on and add a policy that only allows reading: for select to anon, authenticated using (true).",
        "Run the Security Advisor in the Supabase dashboard (Advisors → Security Advisor) or `supabase db advisors`: it also lists tables created in the dashboard, which shipbelt can't see.",
      ],
      pl: [
        "Włącz RLS dla tabeli {table} w nowej migracji (nie zmieniaj migracji, które już zostały wykonane): alter table {tableSql} enable row level security;",
        "Dodaj zasady (policies), które określają, kto może co robić, zwykle tak, żeby każdy użytkownik miał dostęp tylko do swoich wierszy, np. using ((select auth.uid()) = user_id). Dopóki ich nie dodasz, API nie zwróci z tej tabeli nic: to bezpieczne, ale część aplikacji może przestać działać.",
        "Jeśli dane mają być publiczne (np. lista produktów), też włącz RLS i dodaj zasadę, która pozwala tylko na odczyt: for select to anon, authenticated using (true).",
        "Uruchom Security Advisor w panelu Supabase (Advisors → Security Advisor) albo `supabase db advisors`: pokaże też tabele utworzone w panelu, których shipbelt nie widzi.",
      ],
    },
    variants: {
      "no-rls-no-grant": {
        what: {
          en: "{file} creates the table {table} in the public schema without Row Level Security (RLS), the switch that makes Supabase check who is asking before it returns or changes a row. shipbelt found nothing in your SQL or browser code that gives the Supabase API access to this table. In 2026 Supabase stopped giving the API access to new tables automatically (in new projects from May 30, in all projects from October 30), but tables created earlier keep their access. shipbelt reads only your files, so it can't tell when the table was created or whether RLS was turned on in the Supabase dashboard.",
          pl: "Plik {file} tworzy tabelę {table} w schemacie public bez Row Level Security (RLS), czyli przełącznika, dzięki któremu Supabase sprawdza, kto pyta, zanim zwróci lub zmieni wiersz. shipbelt nie znalazł w Twoim kodzie SQL ani w kodzie przeglądarki niczego, co daje API Supabase dostęp do tej tabeli. W 2026 roku Supabase przestał automatycznie dawać API dostęp do nowych tabel (w nowych projektach od 30 maja, we wszystkich od 30 października), ale tabele utworzone wcześniej ten dostęp zachowują. shipbelt czyta tylko Twoje pliki, więc nie wie, kiedy tabela powstała ani czy RLS nie zostało włączone w panelu Supabase.",
        },
        impact: NO_GRANT_IMPACT,
      },
      permissive: {
        title: {
          en: "Too-open policy on table {table}",
          pl: "Zbyt otwarta zasada dostępu do tabeli {table}",
        },
        what: {
          en: "In {file}, the policy \"{policy}\" ({command}) on table {table} {conditionWhat}. As a result, {access}. shipbelt reads only your SQL files: if this policy was later changed in the Supabase dashboard, check it there.",
          pl: "W pliku {file} zasada „{policy}” ({command}) dla tabeli {table} {conditionWhatPl}. W efekcie {accessPl}. shipbelt czyta tylko Twoje pliki SQL: jeśli ta zasada została później zmieniona w panelu Supabase, sprawdź ją tam.",
        },
        impact: {
          en: "Depending on the command, someone could add fake data, or overwrite or delete other people's data, with a single request that uses the public key from your app's code, at most after signing up. Wiz's 2026 report on Moltbook shows why this matters: after the first fix blocked reading the data, writing was still open and anyone could modify every post. Sometimes an open policy is intentional, for example a public sign-up form that only adds rows; if so, keep it limited to adding rows and check what can be saved.",
          pl: "W zależności od polecenia ktoś może jednym zapytaniem, z kluczem publicznym z kodu aplikacji (co najwyżej po założeniu konta), dodać fałszywe dane albo nadpisać lub usunąć dane innych osób. Raport Wiz z 2026 roku o Moltbook pokazuje, dlaczego to ważne: po pierwszej poprawce, która zablokowała odczyt danych, zapis nadal był otwarty i każdy mógł zmieniać wszystkie posty. Czasem otwarta zasada jest zamierzona, np. publiczny formularz zapisu, który tylko dodaje wiersze; wtedy ogranicz ją do dodawania wierszy i sprawdź, co da się w nich zapisać.",
        },
        fix: {
          en: [
            "In a new migration, drop the policy \"{policy}\" on {tableSql} and create it again with a condition that checks the user, for example (select auth.uid()) = user_id in both using and with check.",
            "Limit it to logged-in users with to authenticated, unless people without an account really need it. A login check alone isn't enough: usually anyone can create an account.",
            "If the table really is a public form (a waitlist, a contact form), allow only insert, never update or delete, and accept as few columns as possible.",
            "Run the Security Advisor in the Supabase dashboard (Advisors → Security Advisor): it also shows policies created or changed outside your SQL files.",
          ],
          pl: [
            "W nowej migracji usuń zasadę „{policy}” z tabeli {tableSql} i utwórz ją ponownie z warunkiem, który sprawdza użytkownika, np. (select auth.uid()) = user_id zarówno w using, jak i w with check.",
            "Ogranicz ją do zalogowanych użytkowników (to authenticated), chyba że osoby bez konta naprawdę jej potrzebują. Samo sprawdzenie logowania nie wystarczy: zwykle każdy może założyć konto.",
            "Jeśli tabela naprawdę jest publicznym formularzem (lista oczekujących, formularz kontaktowy), pozwól tylko na insert, nigdy na update ani delete, i przyjmuj jak najmniej kolumn.",
            "Uruchom Security Advisor w panelu Supabase (Advisors → Security Advisor): pokaże też zasady utworzone lub zmienione poza Twoimi plikami SQL.",
          ],
        },
      },
      "rls-off": {
        title: RLS_OFF_TITLE,
        what: {
          en: "{file} turns off Row Level Security (RLS) for the table {table} in the public schema (disable row level security), and {evidence}. {origin}RLS is the switch that makes Supabase check who is asking before it returns or changes a row; while it is off, the table's policies are ignored. None of your later SQL files turns it back on. shipbelt reads only the SQL files in your project: if RLS was turned on again in the Supabase dashboard, shipbelt can't see that, so check the table there.",
          pl: "Plik {file} wyłącza Row Level Security (RLS) dla tabeli {table} w schemacie public (disable row level security), a {evidencePl}. {originPl}RLS to przełącznik, dzięki któremu Supabase sprawdza, kto pyta, zanim zwróci lub zmieni wiersz; gdy jest wyłączony, zasady dostępu tej tabeli są pomijane. Żaden z Twoich późniejszych plików SQL nie włącza go z powrotem. shipbelt czyta tylko pliki SQL z Twojego projektu: jeśli RLS zostało ponownie włączone w panelu Supabase, shipbelt tego nie widzi, więc sprawdź tabelę tam.",
        },
        fix: RLS_OFF_FIX,
      },
      "rls-off-no-grant": {
        title: RLS_OFF_TITLE,
        what: {
          en: "{file} turns off Row Level Security (RLS) for the table {table} in the public schema (disable row level security), and none of your later SQL files turns it back on. {origin}RLS is the switch that makes Supabase check who is asking before it returns or changes a row. shipbelt found nothing in your SQL or browser code that gives the Supabase API access to this table. In 2026 Supabase stopped giving the API access to new tables automatically (in new projects from May 30, in all projects from October 30), but tables created earlier keep their access. shipbelt reads only your files, so it can't tell when the table was created or whether RLS was turned on again in the Supabase dashboard.",
          pl: "Plik {file} wyłącza Row Level Security (RLS) dla tabeli {table} w schemacie public (disable row level security) i żaden z Twoich późniejszych plików SQL nie włącza go z powrotem. {originPl}RLS to przełącznik, dzięki któremu Supabase sprawdza, kto pyta, zanim zwróci lub zmieni wiersz. shipbelt nie znalazł w Twoim kodzie SQL ani w kodzie przeglądarki niczego, co daje API Supabase dostęp do tej tabeli. W 2026 roku Supabase przestał automatycznie dawać API dostęp do nowych tabel (w nowych projektach od 30 maja, we wszystkich od 30 października), ale tabele utworzone wcześniej ten dostęp zachowują. shipbelt czyta tylko Twoje pliki, więc nie wie, kiedy tabela powstała ani czy RLS nie zostało ponownie włączone w panelu Supabase.",
        },
        impact: NO_GRANT_IMPACT,
        fix: RLS_OFF_FIX,
      },
      storage: {
        title: {
          en: "Too-open Storage policy \"{policy}\"",
          pl: "Zbyt otwarta zasada Storage „{policy}”",
        },
        what: {
          en: "In {file}, the policy \"{policy}\" ({command}) on storage.objects, the table behind Supabase Storage, {conditionWhat}. As a result, {access}. shipbelt reads only your SQL files: if this policy was later changed in the Supabase dashboard, check it there.",
          pl: "W pliku {file} zasada „{policy}” ({command}) dla storage.objects, czyli tabeli, w której Supabase Storage zapisuje pliki, {conditionWhatPl}. W efekcie {accessPl}. shipbelt czyta tylko Twoje pliki SQL: jeśli ta zasada została później zmieniona w panelu Supabase, sprawdź ją tam.",
        },
        impact: {
          en: "With a single request that uses the public key from your app's code (at most after signing up), someone could replace other people's photos and documents with their own files, delete them, or fill your storage with files you pay for. Public buckets let everyone download files anyway, but uploading, overwriting and deleting still go through these policies.",
          pl: "Jednym zapytaniem z kluczem publicznym z kodu aplikacji (co najwyżej po założeniu konta) ktoś może podmienić cudze zdjęcia i dokumenty na własne pliki, usunąć je albo zapełnić Twój Storage plikami, za które płacisz. Z bucketów publicznych każdy i tak może pobierać pliki, ale przesyłanie, nadpisywanie i usuwanie nadal przechodzi przez te zasady.",
        },
        fix: {
          en: [
            "In a new migration, drop the policy \"{policy}\" on storage.objects and create it again with a condition that checks who owns the file, for example bucket_id = {bucketSql} and (storage.foldername(name))[1] = (select auth.uid()::text), so each user can only reach files in a folder named after their user id.",
            "Limit it to logged-in users with to authenticated, and upload each file into a folder named after the user's id (for example <user id>/avatar.png).",
            "If files in this bucket are meant to be public, let everyone read them, but keep uploading, overwriting and deleting limited to the owner.",
            "In the Supabase dashboard, open Storage → Policies and check the policies of every bucket: policies created there aren't in your SQL files.",
          ],
          pl: [
            "W nowej migracji usuń zasadę „{policy}” z storage.objects i utwórz ją ponownie z warunkiem, który sprawdza właściciela pliku, np. bucket_id = {bucketSql} and (storage.foldername(name))[1] = (select auth.uid()::text), żeby każdy użytkownik miał dostęp tylko do plików w folderze nazwanym jego id.",
            "Ogranicz ją do zalogowanych użytkowników (to authenticated) i przesyłaj każdy plik do folderu nazwanego id użytkownika (np. <id użytkownika>/avatar.png).",
            "Jeśli pliki w tym buckecie mają być publiczne, pozwól wszystkim je czytać, ale przesyłanie, nadpisywanie i usuwanie zostaw tylko właścicielowi.",
            "W panelu Supabase otwórz Storage → Policies i sprawdź zasady każdego bucketu: zasad utworzonych tam nie ma w Twoich plikach SQL.",
          ],
        },
      },
    },
  },
  prompts: {
    generic: {
      en: "My Supabase project creates the table {table} in {file} (line {line}) without Row Level Security. Write a new migration that runs alter table {tableSql} enable row level security; and adds policies so that each user can only read and change their own rows, for example (select auth.uid()) = user_id. If the table has no column that says who owns a row, tell me and propose one. If some of its data is meant to be public, allow only reading it. Don't edit old migrations, and don't use the service role or secret key in client code to get around RLS. Never print any keys. Then check every other table in the public schema the same way and list the tables and policies you changed.",
      pl: "Mój projekt Supabase tworzy tabelę {table} w pliku {file} (linia {line}) bez Row Level Security. Napisz nową migrację, która wykona alter table {tableSql} enable row level security; i doda zasady, dzięki którym każdy użytkownik może czytać i zmieniać tylko swoje własne wiersze, np. (select auth.uid()) = user_id. Jeśli tabela nie ma kolumny, która mówi, do kogo należy wiersz, powiedz mi o tym i zaproponuj taką kolumnę. Jeśli część danych ma być publiczna, pozwól tylko na ich odczyt. Nie zmieniaj starych migracji i nie używaj roli service_role ani klucza sekretnego w kodzie klienta, żeby obejść RLS. Nigdy nie wypisuj żadnych kluczy. Potem sprawdź w ten sam sposób każdą inną tabelę w schemacie public i wymień tabele i zasady, które zmieniłeś.",
    },
    builder: {
      en: "Security fix: the table {table} in my Supabase database has no Row Level Security. Turn on Row Level Security for {table} and add policies so that each user can only see and change their own rows; data that is meant to be public may be readable by everyone, but not editable. Check every other table the same way, keep the app working, never show me any keys, and tell me which tables and policies you changed.",
      pl: "Poprawka bezpieczeństwa: tabela {table} w mojej bazie Supabase nie ma Row Level Security. Włącz Row Level Security dla tabeli {table} i dodaj zasady, dzięki którym każdy użytkownik widzi i zmienia tylko swoje wiersze; dane, które mają być publiczne, mogą być do odczytu dla wszystkich, ale bez możliwości zmian. Sprawdź w ten sam sposób każdą inną tabelę, zadbaj, żeby aplikacja dalej działała, nigdy nie pokazuj mi żadnych kluczy i napisz, które tabele i zasady zmieniłeś.",
    },
    agent: {
      en: `Fix a critical security issue: {file}:{line} creates {tableSql} without Row Level Security. ${NO_RLS_AGENT_STEPS.en}`,
      pl: `Napraw krytyczny problem bezpieczeństwa: {file}:{line} tworzy tabelę {tableSql} bez Row Level Security. ${NO_RLS_AGENT_STEPS.pl}`,
    },
  },
  promptVariants: {
    permissive: {
      generic: {
        en: "In my Supabase project, {file} (line {line}) defines the policy \"{policy}\" ({command}) on table {table}; its condition is {condition}, so {access}. Write a new migration that drops this policy and replaces it with one that lets each user change only their own rows, for example (select auth.uid()) = user_id in both using and with check, limited to the authenticated role. If the table has no column that says who owns a row, tell me and propose one. If the table is meant to accept public submissions, keep only an insert policy and explain what it allows. Don't edit old migrations, don't turn off Row Level Security, and don't use the service role or secret key in client code. Never print any keys. List the policies you changed.",
        pl: "W moim projekcie Supabase plik {file} (linia {line}) definiuje zasadę „{policy}” ({command}) dla tabeli {table}; jej warunkiem jest {conditionPl}, więc {accessPl}. Napisz nową migrację, która usunie tę zasadę i zastąpi ją taką, która pozwala każdemu użytkownikowi zmieniać tylko jego własne wiersze, np. (select auth.uid()) = user_id zarówno w using, jak i w with check, ograniczoną do roli authenticated. Jeśli tabela nie ma kolumny, która mówi, do kogo należy wiersz, powiedz mi o tym i zaproponuj taką kolumnę. Jeśli tabela ma przyjmować publiczne zgłoszenia, zostaw tylko zasadę dla insert i wyjaśnij, na co pozwala. Nie zmieniaj starych migracji, nie wyłączaj Row Level Security i nie używaj roli service_role ani klucza sekretnego w kodzie klienta. Nigdy nie wypisuj żadnych kluczy. Wymień zasady, które zmieniłeś.",
      },
      builder: {
        en: "Security fix: in my Supabase database, the condition of the policy \"{policy}\" on table {table} is {condition}, so {access}. Replace it with a policy that lets each user change only their own rows (compare the logged-in user's id with the column that stores the owner). Check the other tables for insert, update, delete or all policies whose condition is only true or only a check that the user is logged in, and fix them the same way. Keep public read access only where the data is meant to be public, keep the app working, never show me any keys, and tell me which policies you changed.",
        pl: "Poprawka bezpieczeństwa: w mojej bazie Supabase warunkiem zasady „{policy}” dla tabeli {table} jest {conditionPl}, więc {accessPl}. Zastąp ją zasadą, która pozwala każdemu użytkownikowi zmieniać tylko jego własne wiersze (porównaj id zalogowanego użytkownika z kolumną, w której zapisany jest właściciel). Sprawdź pozostałe tabele pod kątem zasad dla insert, update, delete lub all, których warunkiem jest tylko true albo samo sprawdzenie, czy użytkownik jest zalogowany, i popraw je tak samo. Publiczny odczyt zostaw tylko tam, gdzie dane mają być publiczne, zadbaj, żeby aplikacja dalej działała, nigdy nie pokazuj mi żadnych kluczy i napisz, które zasady zmieniłeś.",
      },
      agent: {
        en: "Fix a security issue: {file}:{line} defines the policy \"{policy}\" ({command}) on {tableSql} with a condition that doesn't check whose row it is ({condition}). 1) Add a new migration (don't edit migrations that already ran) that runs drop policy if exists \"{policy}\" on {tableSql}; and creates a replacement for the authenticated role with using ((select auth.uid()) = <owner column>) and the same with check. 2) If the table has no owner column, stop and propose one. 3) Search all .sql files for other create policy and alter policy statements for insert, update, delete or all whose using or with check is only true, auth.uid() is not null or auth.role() = 'authenticated', and fix them the same way; leave select policies on intentionally public data alone. 4) Check that the client code still works with the new policies. 5) If the Supabase CLI is available, run supabase db advisors. Never print keys or connection strings.",
        pl: "Napraw problem bezpieczeństwa: {file}:{line} definiuje zasadę „{policy}” ({command}) dla tabeli {tableSql} z warunkiem, który nie sprawdza, czyj to wiersz ({conditionPl}). 1) Dodaj nową migrację (nie zmieniaj migracji, które już zostały wykonane), która wykona drop policy if exists \"{policy}\" on {tableSql}; i utworzy zasadę zastępczą dla roli authenticated z using ((select auth.uid()) = <kolumna właściciela>) i tym samym w with check. 2) Jeśli tabela nie ma kolumny właściciela, zatrzymaj się i zaproponuj taką kolumnę. 3) Przeszukaj wszystkie pliki .sql pod kątem innych poleceń create policy i alter policy dla insert, update, delete lub all, w których using lub with check to tylko true, auth.uid() is not null albo auth.role() = 'authenticated', i popraw je tak samo; zasady select dla danych, które celowo są publiczne, zostaw bez zmian. 4) Sprawdź, czy kod klienta dalej działa z nowymi zasadami. 5) Jeśli masz dostęp do Supabase CLI, uruchom supabase db advisors. Nigdy nie wypisuj kluczy ani danych połączenia z bazą.",
      },
    },
    // A warning: shipbelt can't tell whether the API reaches the table, so the prompt doesn't call it critical.
    "no-rls-no-grant": {
      agent: {
        en: `Fix a security issue: {file}:{line} creates {tableSql} without Row Level Security. ${NO_RLS_AGENT_STEPS.en}`,
        pl: `Napraw problem bezpieczeństwa: {file}:{line} tworzy tabelę {tableSql} bez Row Level Security. ${NO_RLS_AGENT_STEPS.pl}`,
      },
    },
    "rls-off": RLS_OFF_PROMPTS,
    "rls-off-no-grant": RLS_OFF_PROMPTS,
    storage: {
      generic: {
        en: "In my Supabase project, {file} (line {line}) defines the Storage policy \"{policy}\" ({command}) on storage.objects, and it doesn't check who owns the file, so {access}. Write a new migration that drops this policy and replaces it with one that lets each user reach only their own files, for example bucket_id = {bucketSql} and (storage.foldername(name))[1] = (select auth.uid()::text), limited to the authenticated role, and change the upload code so that every file goes into a folder named after the user's id. If files in this bucket are meant to be public, keep reading public, but not uploading, overwriting or deleting. Don't edit old migrations, and don't use the service role or secret key in client code. Never print any keys. List the policies you changed.",
        pl: "W moim projekcie Supabase plik {file} (linia {line}) definiuje zasadę Storage „{policy}” ({command}) dla storage.objects, która nie sprawdza, do kogo należy plik, więc {accessPl}. Napisz nową migrację, która usunie tę zasadę i zastąpi ją taką, która daje każdemu użytkownikowi dostęp tylko do jego własnych plików, np. bucket_id = {bucketSql} and (storage.foldername(name))[1] = (select auth.uid()::text), ograniczoną do roli authenticated, i zmień kod przesyłania tak, żeby każdy plik trafiał do folderu nazwanego id użytkownika. Jeśli pliki w tym buckecie mają być publiczne, zostaw publiczny odczyt, ale nie przesyłanie, nadpisywanie ani usuwanie. Nie zmieniaj starych migracji i nie używaj roli service_role ani klucza sekretnego w kodzie klienta. Nigdy nie wypisuj żadnych kluczy. Wymień zasady, które zmieniłeś.",
      },
      builder: {
        en: "Security fix: in my Supabase Storage, the policy \"{policy}\" doesn't check who owns a file, so {access}. Replace it with policies that let each user upload, change and delete only their own files (store each file in a folder named after the user's id and check that folder in the policy). Check the other Storage policies the same way, keep public downloads only where files are meant to be public, keep the app working, never show me any keys, and tell me which policies you changed.",
        pl: "Poprawka bezpieczeństwa: w moim Supabase Storage zasada „{policy}” nie sprawdza, do kogo należy plik, więc {accessPl}. Zastąp ją zasadami, które pozwalają każdemu użytkownikowi przesyłać, zmieniać i usuwać tylko jego własne pliki (zapisuj każdy plik w folderze nazwanym id użytkownika i sprawdzaj ten folder w zasadzie). Sprawdź w ten sam sposób pozostałe zasady Storage, publiczne pobieranie zostaw tylko tam, gdzie pliki mają być publiczne, zadbaj, żeby aplikacja dalej działała, nigdy nie pokazuj mi żadnych kluczy i napisz, które zasady zmieniłeś.",
      },
      agent: {
        en: "Fix a security issue: {file}:{line} defines the Storage policy \"{policy}\" ({command}) on storage.objects without checking who owns the file. 1) Add a new migration (don't edit migrations that already ran) that runs drop policy if exists \"{policy}\" on storage.objects; and creates a replacement for the authenticated role with bucket_id = {bucketSql} and (storage.foldername(name))[1] = (select auth.uid()::text) in using and with check. 2) Find the upload code (supabase.storage.from(...).upload) and make it store each file with the user's id as the first folder. 3) Search all .sql files for other policies on storage.objects for insert, update, delete or all whose condition is only true, a bucket check or a login check, and fix them the same way. 4) Check that downloads still work, including public URLs. Never print keys or connection strings.",
        pl: "Napraw problem bezpieczeństwa: {file}:{line} definiuje zasadę Storage „{policy}” ({command}) dla storage.objects bez sprawdzania, do kogo należy plik. 1) Dodaj nową migrację (nie zmieniaj migracji, które już zostały wykonane), która wykona drop policy if exists \"{policy}\" on storage.objects; i utworzy zasadę zastępczą dla roli authenticated z bucket_id = {bucketSql} and (storage.foldername(name))[1] = (select auth.uid()::text) w using i with check. 2) Znajdź kod przesyłania plików (supabase.storage.from(...).upload) i spraw, żeby zapisywał każdy plik z id użytkownika jako pierwszym folderem. 3) Przeszukaj wszystkie pliki .sql pod kątem innych zasad dla storage.objects dla insert, update, delete lub all, których warunkiem jest tylko true, sprawdzenie bucketu albo sprawdzenie logowania, i popraw je tak samo. 4) Sprawdź, czy pobieranie plików dalej działa, także przez publiczne adresy URL. Nigdy nie wypisuj kluczy ani danych połączenia z bazą.",
      },
    },
  },
  references: [
    { label: "Supabase: Row Level Security", url: "https://supabase.com/docs/guides/database/postgres/row-level-security" },
    { label: "Supabase: Security Advisor (database advisors)", url: "https://supabase.com/docs/guides/database/database-advisors" },
    { label: "Supabase: Storage access control", url: "https://supabase.com/docs/guides/storage/security/access-control" },
    { label: "Supabase changelog: new tables no longer exposed to the Data API automatically (2026)", url: "https://supabase.com/changelog/45329" },
    { label: "NVD: CVE-2025-48757 (Lovable, insufficient RLS)", url: "https://nvd.nist.gov/vuln/detail/CVE-2025-48757" },
    { label: "Wiz: exposed Moltbook database (2026)", url: "https://wiz.io/blog/exposed-moltbook-database-reveals-millions-of-api-keys" },
  ],
  check(ctx) {
    const sqlFiles = ctx.files
      .filter((f) => f.name.endsWith(".sql") && !TEST_DIR.test(f.path) && !isDownMigration(f.name))
      .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    if (sqlFiles.length === 0) return [];

    const drizzleDirs = ctx.files.filter((f) => f.path.endsWith("/meta/_journal.json")).map((f) => f.path.slice(0, -"meta/_journal.json".length));
    const parsed = sqlFiles.map((file) => {
      const sql = new Sql(file.content, maskSql(file.content));
      return { file, sql, marker: SUPABASE_MARKER.test(sql.code) };
    });
    const supabaseProject = usesSupabase(ctx.files) || parsed.some((p) => p.marker);

    const facts: Facts = { revoked: new Set(), granted: new Set(), unsure: false, createdElsewhere: new Set() };
    const factory: FindingFactory = (file, index, init) => ctx.findingAt(file, index, init);
    const perFile = parsed.map(({ file, sql, marker }) => {
      const otherTool = ORM_DIR.test(file.path) || drizzleDirs.some((dir) => file.path.startsWith(dir)) || OTHER_DIALECT.test(sql.code);
      const considered = SUPABASE_DIR.test(file.path) || marker || (supabaseProject && !otherTool);
      return { file, events: collect(file, sql, considered, facts, factory).sort((a, b) => a.at - b.at) };
    });

    // Replay every file in order: later migrations can drop, rename or move a table, and turn RLS on or off.
    const state = replay(perFile, factory);
    const out = facts.unsure ? [] : tableFindings(ctx, state, facts);
    for (const { finding } of state.policies.values()) if (finding) out.push(finding);
    return out;
  },
};
