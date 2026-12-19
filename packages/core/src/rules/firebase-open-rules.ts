import { maskAll } from "../backup-mask.js";
import { extension } from "../classify.js";
import type { Finding, Rule, ScanContext, ScannedFile, Severity } from "../types.js";

/**
 * Firebase Security Rules that let everyone in: Cloud Firestore and Cloud Storage rules
 * (`allow …;` with no condition, `if true`, or the test-mode `request.time < timestamp.date(…)`)
 * and Realtime Database rules JSON (`".write": true`, `".read": "true"`, test-mode `"now < …"`).
 *
 * Only conditions that are open to everyone are reported: a condition counts as open when
 * one of its top-level `||` alternatives is exactly `true` or exactly the test-mode date
 * check. Anything else (`request.auth != null`, owner checks, `if false`, a date check
 * combined with `&&`) is left alone.
 */

type Service = "firestore" | "storage" | "database";

interface ServiceInfo {
  /** Product name, the same in both languages. */
  service: string;
  /** Where the rules live in the Firebase console. */
  console: string;
  /** Firebase CLI command that deploys these rules. */
  deploy: string;
  things: string;
  thingsPl: string;
  /** Owner-only rule in this service's syntax (Firebase's "content-owner only access"). */
  example: string;
}

const SERVICES: Record<Service, ServiceInfo> = {
  firestore: {
    service: "Cloud Firestore",
    console: "Firestore Database → Rules",
    deploy: "firebase deploy --only firestore",
    things: "data",
    thingsPl: "dane",
    example: "match /users/{userId}/{document=**} { allow read, write: if request.auth != null && request.auth.uid == userId; }",
  },
  storage: {
    service: "Cloud Storage for Firebase",
    console: "Storage → Rules",
    deploy: "firebase deploy --only storage",
    things: "files",
    thingsPl: "pliki",
    example: "match /users/{userId}/{allPaths=**} { allow read, write: if request.auth != null && request.auth.uid == userId; }",
  },
  database: {
    service: "Realtime Database",
    console: "Realtime Database → Rules",
    deploy: "firebase deploy --only database",
    things: "data",
    thingsPl: "dane",
    example: `"users": { "$uid": { ".read": "auth !== null && auth.uid === $uid", ".write": "auth !== null && auth.uid === $uid" } }`,
  },
};

/** Test helpers and fixtures: rules there are not deployed. */
const TEST_DIR = /(^|\/)(__tests__|__mocks__|__fixtures__|fixtures|tests?|spec|e2e|cypress)\//;

const READ_OPS = new Set(["read", "get", "list"]);
const ALL_OPS = new Set(["read", "get", "list", "write", "create", "update", "delete"]);

// ---------------------------------------------------------------------------
// Text helpers (no regex over comments or strings, so offsets stay exact)
// ---------------------------------------------------------------------------

/** Index just past the string literal that starts at `start` (stops at a line break if unterminated). */
function stringEnd(text: string, start: number): number {
  const quote = text[start];
  for (let i = start + 1; i < text.length; i++) {
    const ch = text[i];
    if (ch === "\\") i++;
    else if (ch === quote) return i + 1;
    else if (ch === "\n") return i;
  }
  return text.length;
}

/** Replace `//` and `/* *\/` comments with spaces, keeping every offset and line break. */
export function stripComments(text: string): string {
  const parts: string[] = [];
  let last = 0;
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      i = stringEnd(text, i);
      continue;
    }
    if (ch === "/" && (text[i + 1] === "/" || text[i + 1] === "*")) {
      let end: number;
      if (text[i + 1] === "/") {
        end = text.indexOf("\n", i);
        if (end === -1) end = text.length;
      } else {
        end = text.indexOf("*/", i + 2);
        end = end === -1 ? text.length : end + 2;
      }
      parts.push(text.slice(last, i), text.slice(i, end).replace(/[^\n]/g, " "));
      last = i = end;
      continue;
    }
    i++;
  }
  parts.push(text.slice(last));
  return parts.join("");
}

/** Split at a top-level operator (outside brackets and strings). */
function splitTopLevel(text: string, op: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"' || ch === "'") {
      i = stringEnd(text, i) - 1;
    } else if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") depth--;
    else if (depth === 0 && text.startsWith(op, i)) {
      out.push(text.slice(from, i));
      from = i + op.length;
      i += op.length - 1;
    }
  }
  out.push(text.slice(from));
  return out;
}

/** `((x))` → `x`, but `(a) || (b)` stays as it is. */
function unwrap(text: string): string {
  let t = text.trim();
  while (t.startsWith("(") && t.endsWith(")")) {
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
    t = t.slice(1, -1).trim();
  }
  return t;
}

const FS_TIME = /^request\.time\s*<=?\s*timestamp\.date\(\s*(\d{4})\s*,\s*(\d{1,2})\s*,\s*(\d{1,2})\s*\)$/;
const FS_TIME_REVERSED = /^timestamp\.date\(\s*(\d{4})\s*,\s*(\d{1,2})\s*,\s*(\d{1,2})\s*\)\s*>=?\s*request\.time$/;
const DB_TIME = /^now\s*<=?\s*(\d{10,16})$/;
const DB_TIME_REVERSED = /^(\d{10,16})\s*>=?\s*now$/;

/** End of a test-mode date check (ms since epoch), or null when `cond` is not one. */
function testModeEnd(cond: string, service: Service): number | null {
  if (service === "database") {
    const m = DB_TIME.exec(cond) ?? DB_TIME_REVERSED.exec(cond);
    return m ? Number(m[1]) : null;
  }
  const m = FS_TIME.exec(cond) ?? FS_TIME_REVERSED.exec(cond);
  if (!m) return null;
  const [year, month, day] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;
  return Date.UTC(year, month - 1, day);
}

/** How a condition lets everyone in: always (`until: null`), until a date, or not at all (null). */
function openness(cond: string | null, service: Service): { until: number | null } | null {
  if (cond === null) return { until: null };
  let until: number | undefined;
  for (const part of splitTopLevel(cond, "||")) {
    const alt = unwrap(part);
    if (alt === "true") return { until: null };
    const end = testModeEnd(alt, service);
    if (end !== null && (until === undefined || end > until)) until = end;
  }
  return until === undefined ? null : { until };
}

type Kind = "open" | "until" | "expired";

function kindOf(open: { until: number | null }, now: number): Kind {
  if (open.until === null) return "open";
  return open.until > now ? "until" : "expired";
}

function isoDate(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

/** "read, add, change and delete" / "czytać, dodawać, zmieniać i usuwać". */
function accessVars(ops: Iterable<string>): { access: string; accessPl: string } {
  const set = new Set(ops);
  const en: string[] = [];
  const pl: string[] = [];
  if ([...set].some((op) => READ_OPS.has(op))) {
    en.push("read");
    pl.push("czytać");
  }
  const write = set.has("write");
  if (write || set.has("create")) {
    en.push("add");
    pl.push("dodawać");
  }
  if (write || set.has("update")) {
    en.push("change");
    pl.push("zmieniać");
  }
  if (write || set.has("delete")) {
    en.push("delete");
    pl.push("usuwać");
  }
  const join = (words: string[], and: string) =>
    words.length < 2 ? (words[0] ?? "") : `${words.slice(0, -1).join(", ")} ${and} ${words[words.length - 1]}`;
  return { access: join(en, "and"), accessPl: join(pl, "i") };
}

/** `/{document=**}` reads as code; say "everything" next to it. */
function pathVars(path: string): { path: string; pathPl: string } {
  const everything = path === "/" || /^\/\{[A-Za-z0-9_]+=\*\*\}$/.test(path);
  return everything
    ? { path: `\`${path}\`, i.e. everything`, pathPl: `\`${path}\`, czyli wszystko` }
    : { path: `\`${path}\``, pathPl: `\`${path}\`` };
}

/**
 * The rule as messages quote it: on one line, with every secret in it masked as in excerpts
 * (a token compared in the condition, `request.auth.token.k == "…"`), then cut to length.
 */
function shortRule(text: string): string {
  const one = maskAll(text.replace(/\s+/g, " ").trim());
  return one.length > 160 ? one.slice(0, 157) + "…" : one;
}

// ---------------------------------------------------------------------------
// Cloud Firestore and Cloud Storage rules
// ---------------------------------------------------------------------------

interface Grant {
  index: number;
  end: number;
  ops: string[];
  kind: Kind;
  until: number | null;
  path: string;
  block: number;
  rule: string;
}

const MATCH = /match\s+(\/[^\s{]*(?:\{[^}\s]*\}[^\s{]*)*)\s*\{/y;
const ALLOW = /allow\s+([a-z]+(?:\s*,\s*[a-z]+)*)\s*/y;
const IF = /if\b/y;
const SERVICE = /\bservice\s+(cloud\.firestore|firebase\.storage)\s*\{/;

function isWordAt(code: string, i: number, word: string): boolean {
  return code.startsWith(word, i) && !/[\w.$]/.test(code[i - 1] ?? "") && /\s/.test(code[i + word.length] ?? "");
}

/** The condition after `if`, up to `;` (included) or the `}` that closes the block (excluded). */
function readCondition(code: string, start: number): { cond: string; end: number } {
  let depth = 0;
  for (let i = start; i < code.length; i++) {
    const ch = code[i];
    if (ch === '"' || ch === "'") {
      i = stringEnd(code, i) - 1;
    } else if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") {
      if (depth === 0) return { cond: code.slice(start, i), end: i };
      depth--;
    } else if (ch === ";" && depth === 0) return { cond: code.slice(start, i), end: i + 1 };
  }
  return { cond: code.slice(start), end: code.length };
}

/** Parse one `allow` statement. Null when it isn't one we understand. */
function parseAllow(code: string, start: number): { ops: string[]; cond: string | null; end: number } | null {
  ALLOW.lastIndex = start;
  const m = ALLOW.exec(code);
  if (!m) return null;
  const ops = m[1]!.split(/\s*,\s*/);
  if (!ops.every((op) => ALL_OPS.has(op))) return null;
  let i = ALLOW.lastIndex;
  const next = code[i];
  if (next === ";") return { ops, cond: null, end: i + 1 };
  if (next === "}") return { ops, cond: null, end: i };
  if (next !== ":") return null;
  i++;
  while (/\s/.test(code[i] ?? "")) i++;
  IF.lastIndex = i;
  if (!IF.exec(code)) return null;
  const { cond, end } = readCondition(code, IF.lastIndex);
  return { ops, cond, end };
}

/** Path of a match block without the fixed `/databases/{database}/documents` or `/b/{bucket}/o` prefix. */
function displayPath(full: string): string {
  const rest = full.replace(/^\/databases\/\{[^}]*\}\/documents/, "").replace(/^\/b\/\{[^}]*\}\/o/, "");
  return rest || "/";
}

/**
 * Real rules nest a handful of `match` blocks; crafted ones nest thousands. Paths longer than
 * this keep only their end, so building them stays linear.
 */
const MAX_PATH = 300;

/** The path of a `match` block inside a block whose path is `parent`. */
function childPath(parent: string, segment: string): string {
  const full = parent + segment;
  return full.length > MAX_PATH ? `…${full.slice(-(MAX_PATH - 1))}` : full;
}

function parseRules(code: string, service: Service, now: number): Grant[] {
  const grants: Grant[] = [];
  // Each open block with its full path so far (computed once per block, not once per `allow`).
  const stack: { path: string; id: number }[] = [];
  const pathHere = () => stack[stack.length - 1]?.path ?? "";
  let nextId = 1;
  let i = 0;
  while (i < code.length) {
    const ch = code[i];
    if (ch === '"' || ch === "'") {
      i = stringEnd(code, i);
      continue;
    }
    if (ch === "m" && isWordAt(code, i, "match")) {
      MATCH.lastIndex = i;
      const m = MATCH.exec(code);
      if (m) {
        stack.push({ path: childPath(pathHere(), m[1]!), id: nextId++ });
        i = MATCH.lastIndex;
        continue;
      }
    }
    if (ch === "a" && isWordAt(code, i, "allow")) {
      const stmt = parseAllow(code, i);
      if (stmt) {
        const open = openness(stmt.cond, service);
        if (open) {
          grants.push({
            index: i,
            end: stmt.end,
            ops: stmt.ops,
            kind: kindOf(open, now),
            until: open.until,
            path: displayPath(pathHere()),
            block: stack[stack.length - 1]?.id ?? 0,
            rule: shortRule(code.slice(i, stmt.end)),
          });
        }
        i = Math.max(stmt.end, i + 1);
        continue;
      }
    }
    if (ch === "{") stack.push({ path: pathHere(), id: nextId++ });
    else if (ch === "}") stack.pop();
    i++;
  }
  return grants;
}

// ---------------------------------------------------------------------------
// Realtime Database rules (JSON with comments and trailing commas allowed)
// ---------------------------------------------------------------------------

type JVal =
  | { t: "obj"; entries: JEntry[]; index: number; end: number }
  | { t: "str"; v: string; index: number; end: number }
  | { t: "bool"; v: boolean; index: number; end: number }
  | { t: "other"; index: number; end: number };

interface JEntry {
  key: string;
  keyIndex: number;
  value: JVal;
}

/** A forgiving JSON reader (comments must already be blanked). Null when the text isn't JSON-like. */
function parseLooseJson(text: string): JVal | null {
  let i = 0;
  const ws = () => {
    while (i < text.length && /\s/.test(text[i]!)) i++;
  };
  const str = (): string | null => {
    if (text[i] !== '"') return null;
    const start = i;
    i = stringEnd(text, i);
    if (text[i - 1] !== '"' || i - start < 2) return null;
    const raw = text.slice(start, i);
    try {
      return JSON.parse(raw) as string;
    } catch {
      return raw.slice(1, -1);
    }
  };
  const value = (depth: number): JVal | null => {
    if (depth > 200) return null;
    ws();
    const start = i;
    const ch = text[i];
    if (ch === "{") {
      i++;
      const entries: JEntry[] = [];
      for (;;) {
        ws();
        if (text[i] === "}") {
          i++;
          return { t: "obj", entries, index: start, end: i };
        }
        const keyIndex = i;
        const key = str();
        if (key === null) return null;
        ws();
        if (text[i] !== ":") return null;
        i++;
        const v = value(depth + 1);
        if (!v) return null;
        entries.push({ key, keyIndex, value: v });
        ws();
        if (text[i] === ",") i++;
        else if (text[i] !== "}") return null;
      }
    }
    if (ch === "[") {
      i++;
      for (;;) {
        ws();
        if (text[i] === "]") {
          i++;
          return { t: "other", index: start, end: i };
        }
        if (!value(depth + 1)) return null;
        ws();
        if (text[i] === ",") i++;
        else if (text[i] !== "]") return null;
      }
    }
    if (ch === '"') {
      const v = str();
      return v === null ? null : { t: "str", v, index: start, end: i };
    }
    const lit = /^(true|false|null|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(text.slice(i, i + 40));
    if (!lit) return null;
    i += lit[0].length;
    return lit[1] === "true" || lit[1] === "false"
      ? { t: "bool", v: lit[1] === "true", index: start, end: i }
      : { t: "other", index: start, end: i };
  };
  const root = value(0);
  ws();
  return root && i === text.length ? root : null;
}

function dbOpenness(v: JVal | undefined, now: number): { kind: Kind; until: number | null } | null {
  if (!v) return null;
  let open: { until: number | null } | null = null;
  if (v.t === "bool") open = v.v ? { until: null } : null;
  else if (v.t === "str") open = openness(v.v.trim(), "database");
  return open ? { kind: kindOf(open, now), until: open.until } : null;
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

function baseVars(service: Service, path: string, rule: string, access: { access: string; accessPl: string }): Record<string, string> {
  const info = SERVICES[service];
  return {
    service: info.service,
    console: info.console,
    deploy: info.deploy,
    things: info.things,
    thingsPl: info.thingsPl,
    example: info.example,
    rule,
    ...pathVars(path),
    ...access,
  };
}

const CHANGES = (ops: string[]) => ops.some((op) => op === "write" || op === "update" || op === "delete");

function checkRulesFile(ctx: ScanContext, file: ScannedFile, service: Service, code: string, now: number): Finding[] {
  const out: Finding[] = [];
  const blocks = new Map<number, Grant[]>();
  for (const grant of parseRules(code, service, now)) {
    const list = blocks.get(grant.block) ?? [];
    list.push(grant);
    blocks.set(grant.block, list);
  }
  const add = (grant: Grant, severity: Severity, variant: string, access: { access: string; accessPl: string }) => {
    const vars = baseVars(service, grant.path, grant.rule, access);
    if (grant.until !== null) vars.date = isoDate(grant.until);
    out.push(
      ctx.findingAt(file, grant.index, {
        ruleId: "firebase-open-rules",
        severity,
        variant,
        length: grant.end - grant.index,
        vars,
      }),
    );
  };
  for (const grants of blocks.values()) {
    const live = grants.filter((g) => g.kind !== "expired");
    const writers = live.filter((g) => CHANGES(g.ops));
    const creators = live.filter((g) => !CHANGES(g.ops) && g.ops.includes("create"));
    // Worded once per block: a block can hold thousands of grants.
    const liveAccess = accessVars(live.flatMap((g) => g.ops));
    if (writers.length) {
      for (const g of writers) add(g, "critical", g.kind === "until" ? "test-mode" : "open-write", liveAccess);
    } else if (creators.length) {
      for (const g of creators) add(g, "warning", "open-create", liveAccess);
    } else {
      for (const g of live) add(g, "warning", "open-read", accessVars(g.ops));
    }
    if (!writers.length && !creators.length) {
      for (const g of grants) {
        if (g.kind === "expired" && (CHANGES(g.ops) || g.ops.includes("create"))) add(g, "warning", "test-mode-expired", accessVars(g.ops));
      }
    }
  }
  return out;
}

function checkDatabaseFile(ctx: ScanContext, file: ScannedFile, code: string, now: number): Finding[] {
  const root = parseLooseJson(code);
  if (root?.t !== "obj") return [];
  const rules = root.entries.find((e) => e.key === "rules")?.value;
  if (rules?.t !== "obj") return [];
  const out: Finding[] = [];
  const raw = (e: JEntry) => `"${e.key}": ${code.slice(e.value.index, e.value.end)}`;

  const walk = (node: Extract<JVal, { t: "obj" }>, path: string, readAbove: boolean, writeAbove: boolean, depth: number) => {
    if (depth > 100) return;
    const readEntry = node.entries.find((e) => e.key === ".read");
    const writeEntry = node.entries.find((e) => e.key === ".write");
    const read = dbOpenness(readEntry?.value, now);
    const write = dbOpenness(writeEntry?.value, now);
    const readLive = !!read && read.kind !== "expired";
    const writeLive = !!write && write.kind !== "expired";

    const add = (entries: JEntry[], severity: Severity, variant: string, ops: string[], until: number | null) => {
      const first = entries.reduce((a, b) => (b.keyIndex < a.keyIndex ? b : a));
      const end = Math.max(...entries.map((e) => e.value.end));
      const vars = baseVars("database", path, shortRule(entries.map(raw).join(", ")), accessVars(ops));
      if (until !== null) vars.date = isoDate(until);
      out.push(ctx.findingAt(file, first.keyIndex, { ruleId: "firebase-open-rules", severity, variant, length: end - first.keyIndex, vars }));
    };

    if (write && writeLive && !writeAbove && writeEntry) {
      const entries = readLive && readEntry ? [readEntry, writeEntry] : [writeEntry];
      const ops = readLive || readAbove ? ["read", "write"] : ["write"];
      add(entries, "critical", write.kind === "until" ? "test-mode" : "open-write", ops, write.until);
    } else if (write?.kind === "expired" && !writeAbove && writeEntry) {
      const entries = read?.kind === "expired" && readEntry ? [readEntry, writeEntry] : [writeEntry];
      add(entries, "warning", "test-mode-expired", read ? ["read", "write"] : ["write"], write.until);
    }
    if (readLive && !readAbove && !writeLive && readEntry) {
      add([readEntry], "warning", "open-read", ["read"], null);
    }

    for (const child of node.entries) {
      if (child.key.startsWith(".") || child.value.t !== "obj") continue;
      const childPath = path === "/" ? `/${child.key}` : `${path}/${child.key}`;
      walk(child.value, childPath, readAbove || readLive, writeAbove || writeLive, depth + 1);
    }
  };
  walk(rules, "/", false, false, 0);
  return out;
}

const DB_HINT_RULES = /"rules"\s*:/;
const DB_HINT_ACCESS = /"\.(?:read|write)"\s*:/;

// ---------------------------------------------------------------------------
// Rules files named in firebase.json
// ---------------------------------------------------------------------------

/** `dir` joined with a path written in a config file, `.` and `..` resolved; null when it leaves the project. */
function joinPath(dir: string, relative: string): string | null {
  const parts = dir ? dir.split("/") : [];
  for (const part of relative.replace(/\\/g, "/").split("/")) {
    if (part === "" || part === ".") continue;
    if (part !== "..") parts.push(part);
    else if (parts.pop() === undefined) return null;
  }
  return parts.join("/");
}

/**
 * Paths of the rules files that firebase.json deploys: `"firestore": { "rules": "…" }`, also as
 * a list of databases or buckets. They can have any name (`config/firestore-rules.txt`), so
 * without this only `*.rules` and JSON files would be read.
 */
function rulesNamedInConfig(files: ScannedFile[]): Set<string> {
  const out = new Set<string>();
  for (const file of files) {
    if (file.name !== "firebase.json") continue;
    let config: unknown;
    try {
      config = JSON.parse(stripComments(file.content));
    } catch {
      continue;
    }
    if (!config || typeof config !== "object") continue;
    const dir = file.path.slice(0, Math.max(0, file.path.lastIndexOf("/")));
    for (const service of ["firestore", "storage", "database"] as const) {
      const value = (config as Record<string, unknown>)[service];
      for (const target of Array.isArray(value) ? value : [value]) {
        const rules = target && typeof target === "object" ? (target as Record<string, unknown>).rules : undefined;
        const path = typeof rules === "string" ? joinPath(dir, rules) : null;
        if (path) out.add(path);
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Texts
// ---------------------------------------------------------------------------

const DEPLOY_STEP = {
  en: "Deploy the new rules with `{deploy}`, or paste them into Firebase console → {console} and publish them. Editing the file alone changes nothing: Firebase uses the rules that were last deployed, and those may also have been edited in the console.",
  pl: "Wdróż nowe reguły poleceniem `{deploy}` albo wklej je w konsoli Firebase → {console} i opublikuj. Sama zmiana pliku niczego nie zmienia: Firebase używa reguł, które zostały ostatnio wdrożone, a te mogły też zostać zmienione w konsoli.",
};

const TEST_STEP = {
  en: "Check them with the rules simulator (Rules Playground) in the Firebase console: a request from someone who isn't signed in should now be denied.",
  pl: "Sprawdź je w symulatorze reguł (Rules Playground) w konsoli Firebase: zapytanie od kogoś, kto nie jest zalogowany, powinno teraz zostać odrzucone.",
};

const OWNER_STEP = {
  en: "Replace the open rule in {file} with rules that check who is signed in. For data that belongs to one user, Firebase calls the pattern \"content-owner only access\", for example: `{example}`",
  pl: "Zastąp otwartą regułę w pliku {file} regułami, które sprawdzają, kto jest zalogowany. Dla danych należących do jednego użytkownika Firebase nazywa ten wzorzec „content-owner only access”, np.: `{example}`",
};

const TEA = {
  en: "In July 2025 the dating-safety app Tea said about 72,000 images, including about 13,000 selfies and photo IDs, were accessed from a legacy storage system, which reports traced to an unprotected Firebase storage bucket.",
  pl: "W lipcu 2025 roku aplikacja Tea, która ma pomagać kobietom bezpiecznie umawiać się na randki, podała, że z jej starego systemu przechowywania danych pobrano bez uprawnień około 72 000 zdjęć, w tym około 13 000 selfie i zdjęć dokumentów tożsamości. Według doniesień był to niezabezpieczony bucket Firebase Storage.",
};

export const firebaseOpenRules: Rule = {
  id: "firebase-open-rules",
  severity: "critical",
  summary: {
    title: {
      en: "Firebase security rules open to everyone",
      pl: "Reguły bezpieczeństwa Firebase otwarte dla wszystkich",
    },
    description: {
      en: "Finds Cloud Firestore, Cloud Storage and Realtime Database rules that let everyone in without a check (if true, no condition, or test mode), including rules files that firebase.json points to. Letting everyone change data is critical; letting everyone only read or add data, and expired test-mode rules, get a warning.",
      pl: "Wyszukuje reguły Cloud Firestore, Cloud Storage i Realtime Database, które wpuszczają każdego bez żadnego sprawdzenia (if true, brak warunku albo tryb testowy), także w plikach reguł wskazanych w firebase.json. Gdy każdy może zmieniać dane, to problem krytyczny; gdy może je tylko czytać albo dodawać, a także przy wygasłych regułach trybu testowego, to ostrzeżenie.",
    },
  },
  text: {
    title: {
      en: "Firebase rules let anyone change your {things}",
      pl: "Reguły Firebase pozwalają każdemu zmieniać Twoje {thingsPl}",
    },
    what: {
      en: "{file} has a {service} security rule that lets everyone in, with no check of who is asking: `{rule}` (path: {path}). Anyone can {access} {things} there without logging in. The Firebase config in your app is public by design (Firebase says its API key only identifies your project), so these rules are the only thing that protects your {things}.",
      pl: "W pliku {file} jest reguła bezpieczeństwa {service}, która wpuszcza wszystkich i nie sprawdza, kto pyta: `{rule}` (ścieżka: {pathPl}). Każdy może tam bez logowania {accessPl} {thingsPl}. Konfiguracja Firebase w Twojej aplikacji jest z założenia publiczna (Firebase pisze, że jej klucz API tylko identyfikuje projekt), więc te reguły to jedyne, co chroni Twoje {thingsPl}.",
    },
    impact: {
      en: "Anyone who knows your project ID, which sits in your app's code, can {access} {things} covered by this rule, without logging in. Firebase's documentation warns that in this situation anyone who guesses your project ID \"can steal, modify, or delete the data\".",
      pl: "Każdy, kto zna identyfikator Twojego projektu (jest w kodzie aplikacji), może bez logowania {accessPl} {thingsPl}, których dotyczy ta reguła. Dokumentacja Firebase ostrzega, że w takiej sytuacji każdy, kto odgadnie identyfikator projektu, może ukraść, zmienić lub usunąć dane.",
    },
    fix: {
      en: [
        OWNER_STEP.en,
        "Let visitors who aren't signed in read only what is meant to be public (like a product list), and allow writes only to signed-in owners or admins. Everything else stays denied.",
        DEPLOY_STEP.en,
        TEST_STEP.en,
      ],
      pl: [
        OWNER_STEP.pl,
        "Bez logowania pozwól czytać tylko to, co ma być publiczne (np. listę produktów), a zapis zostaw wyłącznie zalogowanym właścicielom lub administratorom. Wszystko inne ma być zablokowane.",
        DEPLOY_STEP.pl,
        TEST_STEP.pl,
      ],
    },
    variants: {
      "test-mode": {
        title: {
          en: "Firebase is still in test mode",
          pl: "Firebase wciąż działa w trybie testowym",
        },
        what: {
          en: "{file} still has the test-mode rule that Firebase offers when you set up {service}: `{rule}` (path: {path}). Until {date} anyone can {access} {things} there without logging in. Firebase describes test mode as one that \"allows anyone to read and overwrite your data\".",
          pl: "W pliku {file} wciąż jest reguła trybu testowego, którą Firebase proponuje przy zakładaniu {service}: `{rule}` (ścieżka: {pathPl}). Do {date} każdy może tam bez logowania {accessPl} {thingsPl}. Firebase sam opisuje tryb testowy jako taki, który pozwala każdemu czytać i nadpisywać Twoje dane.",
        },
        impact: {
          en: `Until that date anyone who knows your project ID can get in, and the ID is in your app's code. When the date passes, the rule stops letting anyone in, your own app included, and the tempting quick fix, moving the date forward, opens everything again. Forgotten, open storage does get found. ${TEA.en}`,
          pl: `Do tej daty Twoje {thingsPl} są otwarte dla każdego, kto zna identyfikator projektu, a ten jest w kodzie aplikacji. Po tej dacie reguła przestaje wpuszczać kogokolwiek, także Twoją aplikację, a kusząca szybka poprawka, czyli przesunięcie daty, znowu otwiera wszystko. Zapomniane, otwarte dane naprawdę ktoś znajduje. ${TEA.pl}`,
        },
        fix: {
          en: [
            "Replace the test-mode rule in {file} with rules that check who is signed in. For data that belongs to one user, Firebase calls the pattern \"content-owner only access\", for example: `{example}`",
            "Don't just move the date forward: that only keeps your {things} open to everyone for longer.",
            DEPLOY_STEP.en,
            TEST_STEP.en,
          ],
          pl: [
            "Zastąp regułę trybu testowego w pliku {file} regułami, które sprawdzają, kto jest zalogowany. Dla danych należących do jednego użytkownika Firebase nazywa ten wzorzec „content-owner only access”, np.: `{example}`",
            "Nie przesuwaj po prostu daty: to tylko przedłuża czas, w którym Twoje {thingsPl} są otwarte dla wszystkich.",
            DEPLOY_STEP.pl,
            TEST_STEP.pl,
          ],
        },
      },
      "test-mode-expired": {
        title: {
          en: "Expired Firebase test-mode rules",
          pl: "Wygasłe reguły trybu testowego Firebase",
        },
        what: {
          en: "{file} has a Firebase test-mode rule for {service}: `{rule}` (path: {path}). Until {date} it let anyone {access} {things} without logging in. That date has passed, so if this is the rule your project uses, it now blocks everyone, your own app included.",
          pl: "W pliku {file} jest reguła trybu testowego Firebase dla {service}: `{rule}` (ścieżka: {pathPl}). Do {date} pozwalała każdemu bez logowania {accessPl} {thingsPl}. Ta data minęła, więc jeśli Twój projekt używa tej reguły, blokuje ona teraz wszystkich, także Twoją aplikację.",
        },
        impact: {
          en: "Nothing is open through this rule right now. The risk is the tempting quick fix when the app stops working: moving the date forward opens your {things} to everyone again. The rules published in the Firebase console may also differ from this file.",
          pl: "Teraz ta reguła niczego nie otwiera. Ryzykiem jest kusząca szybka poprawka, gdy aplikacja przestanie działać: przesunięcie daty znowu otwiera Twoje {thingsPl} dla wszystkich. Reguły opublikowane w konsoli Firebase mogą też różnić się od tego pliku.",
        },
        fix: {
          en: [
            "Check which rules are actually published in Firebase console → {console}.",
            "Replace the test-mode rule in {file} with rules that check who is signed in, for example: `{example}`. Don't just move the date forward.",
            DEPLOY_STEP.en,
          ],
          pl: [
            "Sprawdź, jakie reguły są faktycznie opublikowane w konsoli Firebase → {console}.",
            "Zastąp regułę trybu testowego w pliku {file} regułami, które sprawdzają, kto jest zalogowany, np.: `{example}`. Nie przesuwaj po prostu daty.",
            DEPLOY_STEP.pl,
          ],
        },
      },
      "open-create": {
        title: {
          en: "Firebase rules let anyone add {things}",
          pl: "Reguły Firebase pozwalają każdemu dodawać {thingsPl}",
        },
        what: {
          en: "{file} has a {service} rule that lets anyone {access} {things} without logging in: `{rule}` (path: {path}). That can be on purpose, for example for a public contact or upload form, but nothing limits who adds what, or how much.",
          pl: "W pliku {file} jest reguła {service}, która pozwala każdemu bez logowania {accessPl} {thingsPl}: `{rule}` (ścieżka: {pathPl}). To może być celowe, np. przy publicznym formularzu kontaktowym albo formularzu przesyłania plików, ale nic nie ogranicza, kto co dodaje ani ile.",
        },
        impact: {
          en: "Anyone can fill this place with spam or junk, or with something much bigger than your app expects. In Cloud Storage that can mean strangers' files stored and served from your account.",
          pl: "Każdy może zasypać to miejsce spamem lub śmieciami albo czymś znacznie większym, niż spodziewa się Twoja aplikacja. W Cloud Storage może to oznaczać cudze pliki przechowywane i udostępniane z Twojego konta.",
        },
        fix: {
          en: [
            "If only signed-in users should add here, require it in {file}: make the rule's condition `request.auth != null` (or stricter).",
            "If it's a public form or upload on purpose, limit what can be written: check the fields, types and sizes of `request.resource` in the rule, and consider Firebase App Check, so only your app can send requests.",
            "If it's intended and already limited, add a `// shipbelt-ignore-next-line` comment above the rule, so shipbelt stops warning about it.",
            DEPLOY_STEP.en,
          ],
          pl: [
            "Jeśli dodawać mają tylko zalogowani użytkownicy, wymagaj tego w pliku {file}: warunkiem reguły ma być `request.auth != null` (albo coś bardziej restrykcyjnego).",
            "Jeśli to celowo publiczny formularz lub upload, ogranicz, co można zapisać: sprawdzaj w regule pola, typy i rozmiary `request.resource` i rozważ Firebase App Check, żeby zapytania mogła wysyłać tylko Twoja aplikacja.",
            "Jeśli tak ma być i zapis jest już ograniczony, dodaj nad regułą komentarz `// shipbelt-ignore-next-line`, żeby shipbelt przestał o tym ostrzegać.",
            DEPLOY_STEP.pl,
          ],
        },
      },
      "open-read": {
        title: {
          en: "Firebase rules let anyone read your {things}",
          pl: "Reguły Firebase pozwalają każdemu czytać Twoje {thingsPl}",
        },
        what: {
          en: "{file} has a {service} rule that lets anyone read {things} without logging in: `{rule}` (path: {path}). That's fine for content meant to be public, like a blog or a product catalog, but not for anything personal, such as profiles, messages, email addresses or uploaded documents.",
          pl: "W pliku {file} jest reguła {service}, która pozwala każdemu bez logowania czytać {thingsPl}: `{rule}` (ścieżka: {pathPl}). To w porządku dla treści, które mają być publiczne, np. bloga albo katalogu produktów, ale nie dla niczego osobistego, np. profili, wiadomości, adresów e-mail czy przesłanych dokumentów.",
        },
        impact: {
          en: `Anyone who knows your project ID can download everything there in one go, not only what your app shows on screen. ${TEA.en}`,
          pl: `Każdy, kto zna identyfikator Twojego projektu, może pobrać wszystko naraz, nie tylko to, co aplikacja pokazuje na ekranie. ${TEA.pl}`,
        },
        fix: {
          en: [
            "Check what is stored there. If anything is personal, allow reading only to the signed-in owner, for example: `{example}`",
            "If it really is public, you can keep the rule. Add a `// shipbelt-ignore-next-line` comment above it, so shipbelt stops warning about it.",
            DEPLOY_STEP.en,
          ],
          pl: [
            "Sprawdź, co tam jest zapisane. Jeśli cokolwiek jest osobiste, pozwól czytać tylko zalogowanemu właścicielowi, np.: `{example}`",
            "Jeśli to naprawdę publiczne dane, możesz zostawić regułę. Dodaj nad nią komentarz `// shipbelt-ignore-next-line`, żeby shipbelt przestał o tym ostrzegać.",
            DEPLOY_STEP.pl,
          ],
        },
      },
    },
  },
  prompts: {
    generic: {
      en: "The {service} security rules in {file} (line {line}) let anyone {access} {things} without logging in: `{rule}` (path: {path}). Rewrite the rules so that each signed-in user can access only their own {things} (check the user's uid), data that is meant to be public is read-only for visitors, and everything else is denied. First look at how my app reads and writes {things}, so the new rules don't break it. Explain each rule in one sentence, then tell me how to deploy the rules (`{deploy}` or Firebase console → {console}) and how to test them with the rules simulator.",
      pl: "Reguły bezpieczeństwa {service} w pliku {file} (linia {line}) pozwalają każdemu bez logowania {accessPl} {thingsPl}: `{rule}` (ścieżka: {pathPl}). Przepisz te reguły tak, żeby każdy zalogowany użytkownik miał dostęp tylko do swoich danych (sprawdzaj jego uid), dane, które mają być publiczne, były dla odwiedzających tylko do odczytu, a wszystko inne było zablokowane. Najpierw sprawdź, jak moja aplikacja czyta i zapisuje {thingsPl}, żeby nowe reguły jej nie zepsuły. Wyjaśnij każdą regułę jednym zdaniem, a potem powiedz mi, jak je wdrożyć (`{deploy}` albo konsola Firebase → {console}) i jak je przetestować w symulatorze reguł.",
    },
    builder: {
      en: "Security fix: my Firebase security rules for {service} let anyone {access} {things} without logging in. Write new Firebase Security Rules for this app: each signed-in user can access only their own {things}, content that is meant to be public is read-only, and everything else is denied. Check how the app uses {service}, so nothing breaks. Show me the complete rules to paste into Firebase console → {console}, and tell me which part of the app each rule is for.",
      pl: "Poprawka bezpieczeństwa: reguły bezpieczeństwa Firebase dla {service} pozwalają każdemu bez logowania {accessPl} {thingsPl}. Napisz nowe reguły Firebase Security Rules dla tej aplikacji: każdy zalogowany użytkownik ma dostęp tylko do swoich danych, treści, które mają być publiczne, są tylko do odczytu, a wszystko inne jest zablokowane. Sprawdź, jak aplikacja korzysta z {service}, żeby nic się nie zepsuło. Pokaż mi pełne reguły do wklejenia w konsoli Firebase → {console} i napisz, do której części aplikacji jest każda reguła.",
    },
    agent: {
      en: "Fix a critical security issue: {file}:{line} has a {service} security rule that lets anyone {access} {things} without logging in: `{rule}` (path: {path}). 1) Check firebase.json to confirm which rules file gets deployed. 2) Find every place the app reads or writes {service} data, to learn which paths it uses and who should access them. 3) Rewrite the rules: each signed-in user can access only their own {things} (check the user's uid), public content is read-only, everything else is denied. 4) If the project has the Firebase Emulator Suite set up, add tests for the new rules (for example with @firebase/rules-unit-testing) and run them. 5) Don't deploy: show me the changes and leave the deploy (`{deploy}`) to me.",
      pl: "Napraw krytyczny problem bezpieczeństwa: {file}:{line} zawiera regułę bezpieczeństwa {service}, która pozwala każdemu bez logowania {accessPl} {thingsPl}: `{rule}` (ścieżka: {pathPl}). 1) Sprawdź w firebase.json, który plik z regułami jest wdrażany. 2) Znajdź wszystkie miejsca, w których aplikacja czyta lub zapisuje dane w {service}, żeby ustalić, jakich ścieżek używa i kto powinien mieć do nich dostęp. 3) Przepisz reguły: każdy zalogowany użytkownik ma dostęp tylko do swoich danych (sprawdzaj jego uid), publiczne treści są tylko do odczytu, wszystko inne jest zablokowane. 4) Jeśli projekt ma skonfigurowany Firebase Emulator Suite, dodaj testy nowych reguł (np. z @firebase/rules-unit-testing) i je uruchom. 5) Nie wdrażaj: pokaż mi zmiany, a wdrożenie (`{deploy}`) zostaw mnie.",
    },
  },
  promptVariants: {
    "test-mode": {
      generic: {
        en: "{file} (line {line}) still has Firebase test-mode rules for {service}: `{rule}`. Until {date} anyone can {access} {things} without logging in. Replace the test-mode rule (don't just extend the date) with rules where each signed-in user can access only their own {things} (check the user's uid), public content is read-only, and everything else is denied. First look at how my app reads and writes {things}, so the new rules don't break it. Explain each rule in one sentence and tell me how to deploy them (`{deploy}` or Firebase console → {console}).",
        pl: "Plik {file} (linia {line}) wciąż zawiera reguły trybu testowego Firebase dla {service}: `{rule}`. Do {date} każdy może bez logowania {accessPl} {thingsPl}. Zastąp regułę trybu testowego (nie przesuwaj po prostu daty) regułami, w których każdy zalogowany użytkownik ma dostęp tylko do swoich danych (sprawdzaj jego uid), publiczne treści są tylko do odczytu, a wszystko inne jest zablokowane. Najpierw sprawdź, jak moja aplikacja czyta i zapisuje {thingsPl}, żeby nowe reguły jej nie zepsuły. Wyjaśnij każdą regułę jednym zdaniem i powiedz mi, jak je wdrożyć (`{deploy}` albo konsola Firebase → {console}).",
      },
      builder: {
        en: "Security fix: my Firebase project is still in test mode for {service}, so until {date} anyone can {access} {things} without logging in. Write proper Firebase Security Rules for this app instead of a later date: each signed-in user can access only their own {things}, public content is read-only, and everything else is denied. Check how the app uses {service}, so nothing breaks, and show me the complete rules to paste into Firebase console → {console}.",
        pl: "Poprawka bezpieczeństwa: mój projekt Firebase wciąż działa w trybie testowym dla {service}, więc do {date} każdy może bez logowania {accessPl} {thingsPl}. Zamiast przesuwać datę, napisz porządne reguły Firebase Security Rules dla tej aplikacji: każdy zalogowany użytkownik ma dostęp tylko do swoich danych, publiczne treści są tylko do odczytu, a wszystko inne jest zablokowane. Sprawdź, jak aplikacja korzysta z {service}, żeby nic się nie zepsuło, i pokaż mi pełne reguły do wklejenia w konsoli Firebase → {console}.",
      },
      agent: {
        en: "Fix a critical security issue: {file}:{line} is still a Firebase test-mode rule for {service} (`{rule}`), open to everyone until {date}. 1) Check firebase.json to confirm which rules file gets deployed. 2) Find every place the app reads or writes {service} data, to learn which paths it uses and who should access them. 3) Replace the test-mode rule (don't extend the date) with rules where each signed-in user can access only their own {things} (check the user's uid), public content is read-only, and everything else is denied. 4) If the Firebase Emulator Suite is set up, add tests for the rules (for example with @firebase/rules-unit-testing) and run them. 5) Don't deploy: show me the changes and leave the deploy (`{deploy}`) to me.",
        pl: "Napraw krytyczny problem bezpieczeństwa: {file}:{line} to wciąż reguła trybu testowego Firebase dla {service} (`{rule}`), otwarta dla wszystkich do {date}. 1) Sprawdź w firebase.json, który plik z regułami jest wdrażany. 2) Znajdź wszystkie miejsca, w których aplikacja czyta lub zapisuje dane w {service}, żeby ustalić, jakich ścieżek używa i kto powinien mieć do nich dostęp. 3) Zastąp regułę trybu testowego (nie przesuwaj daty) regułami, w których każdy zalogowany użytkownik ma dostęp tylko do swoich danych (sprawdzaj jego uid), publiczne treści są tylko do odczytu, a wszystko inne jest zablokowane. 4) Jeśli skonfigurowany jest Firebase Emulator Suite, dodaj testy reguł (np. z @firebase/rules-unit-testing) i je uruchom. 5) Nie wdrażaj: pokaż mi zmiany, a wdrożenie (`{deploy}`) zostaw mnie.",
      },
    },
    "test-mode-expired": {
      generic: {
        en: "{file} (line {line}) has an expired Firebase test-mode rule for {service}: `{rule}` (it let everyone in until {date}). Replace it with proper rules instead of extending the date: each signed-in user can access only their own {things} (check the user's uid), public content is read-only, and everything else is denied. First look at how my app reads and writes {things}, so the new rules don't break it, and tell me how to deploy them (`{deploy}` or Firebase console → {console}).",
        pl: "Plik {file} (linia {line}) zawiera wygasłą regułę trybu testowego Firebase dla {service}: `{rule}` (wpuszczała wszystkich do {date}). Zamiast przesuwać datę, zastąp ją porządnymi regułami: każdy zalogowany użytkownik ma dostęp tylko do swoich danych (sprawdzaj jego uid), publiczne treści są tylko do odczytu, a wszystko inne jest zablokowane. Najpierw sprawdź, jak moja aplikacja czyta i zapisuje {thingsPl}, żeby nowe reguły jej nie zepsuły, i powiedz mi, jak je wdrożyć (`{deploy}` albo konsola Firebase → {console}).",
      },
      builder: {
        en: "My Firebase project used test-mode rules for {service} that expired on {date}. Don't extend the date. Write proper Firebase Security Rules for this app instead: each signed-in user can access only their own {things}, public content is read-only, and everything else is denied. Check how the app uses {service}, so nothing breaks, and show me the complete rules to paste into Firebase console → {console}.",
        pl: "Mój projekt Firebase używał dla {service} reguł trybu testowego, które wygasły {date}. Nie przesuwaj daty. Zamiast tego napisz porządne reguły Firebase Security Rules dla tej aplikacji: każdy zalogowany użytkownik ma dostęp tylko do swoich danych, publiczne treści są tylko do odczytu, a wszystko inne jest zablokowane. Sprawdź, jak aplikacja korzysta z {service}, żeby nic się nie zepsuło, i pokaż mi pełne reguły do wklejenia w konsoli Firebase → {console}.",
      },
      agent: {
        en: "{file}:{line} is an expired Firebase test-mode rule for {service} (`{rule}`, open to everyone until {date}). Don't extend the date. 1) Check firebase.json to confirm which rules file gets deployed. 2) Find every place the app reads or writes {service} data. 3) Replace the rule with rules where each signed-in user can access only their own {things} (check the user's uid), public content is read-only, and everything else is denied. 4) If the Firebase Emulator Suite is set up, add tests for the rules and run them. 5) Don't deploy: show me the changes and leave the deploy (`{deploy}`) to me.",
        pl: "{file}:{line} to wygasła reguła trybu testowego Firebase dla {service} (`{rule}`, otwarta dla wszystkich do {date}). Nie przesuwaj daty. 1) Sprawdź w firebase.json, który plik z regułami jest wdrażany. 2) Znajdź wszystkie miejsca, w których aplikacja czyta lub zapisuje dane w {service}. 3) Zastąp regułę regułami, w których każdy zalogowany użytkownik ma dostęp tylko do swoich danych (sprawdzaj jego uid), publiczne treści są tylko do odczytu, a wszystko inne jest zablokowane. 4) Jeśli skonfigurowany jest Firebase Emulator Suite, dodaj testy reguł i je uruchom. 5) Nie wdrażaj: pokaż mi zmiany, a wdrożenie (`{deploy}`) zostaw mnie.",
      },
    },
    "open-create": {
      generic: {
        en: "The {service} security rules in {file} (line {line}) let anyone {access} {things} without logging in: `{rule}` (path: {path}). Check what my app uses this for. If only signed-in users should add here, require request.auth != null. If it's a public form or upload, keep it open but validate request.resource: allowed fields, types and sizes. Explain the change and tell me how to deploy it (`{deploy}` or Firebase console → {console}).",
        pl: "Reguły bezpieczeństwa {service} w pliku {file} (linia {line}) pozwalają każdemu bez logowania {accessPl} {thingsPl}: `{rule}` (ścieżka: {pathPl}). Sprawdź, do czego moja aplikacja tego używa. Jeśli dodawać mają tylko zalogowani użytkownicy, wymagaj request.auth != null. Jeśli to publiczny formularz lub upload, zostaw go otwartym, ale sprawdzaj request.resource: dozwolone pola, typy i rozmiary. Wyjaśnij zmianę i powiedz mi, jak ją wdrożyć (`{deploy}` albo konsola Firebase → {console}).",
      },
      builder: {
        en: "Security check: my Firebase security rules for {service} let anyone {access} {things} without logging in. If only signed-in users should do that, require sign-in in the rules. If it's a public form or upload, add limits on fields, types and sizes. Show me the complete updated rules to paste into Firebase console → {console}.",
        pl: "Sprawdzenie bezpieczeństwa: reguły Firebase dla {service} pozwalają każdemu bez logowania {accessPl} {thingsPl}. Jeśli mają to robić tylko zalogowani użytkownicy, wymagaj logowania w regułach. Jeśli to publiczny formularz lub upload, dodaj ograniczenia pól, typów i rozmiarów. Pokaż mi pełne, poprawione reguły do wklejenia w konsoli Firebase → {console}.",
      },
      agent: {
        en: "{file}:{line} has a {service} rule that lets anyone {access} {things} without logging in (`{rule}`; path: {path}). 1) Find where the app writes there and decide whether visitors who aren't signed in really need to. 2) If not, require request.auth != null. 3) If yes, validate request.resource (allowed fields, types, sizes) in the rule. 4) If the Firebase Emulator Suite is set up, add tests for the rule and run them. 5) Don't deploy: show me the changes and leave the deploy (`{deploy}`) to me.",
        pl: "{file}:{line} zawiera regułę {service}, która pozwala każdemu bez logowania {accessPl} {thingsPl} (`{rule}`; ścieżka: {pathPl}). 1) Znajdź, gdzie aplikacja tam zapisuje, i ustal, czy niezalogowani odwiedzający naprawdę muszą to robić. 2) Jeśli nie, wymagaj request.auth != null. 3) Jeśli tak, sprawdzaj w regule request.resource (dozwolone pola, typy, rozmiary). 4) Jeśli skonfigurowany jest Firebase Emulator Suite, dodaj testy reguły i je uruchom. 5) Nie wdrażaj: pokaż mi zmiany, a wdrożenie (`{deploy}`) zostaw mnie.",
      },
    },
    "open-read": {
      generic: {
        en: "The {service} security rules in {file} (line {line}) let anyone read {things} without logging in: `{rule}` (path: {path}). Check what my app stores there. If any of it is personal (profiles, messages, email addresses, private uploads), change the rules so only the signed-in owner can read it (check the user's uid), and keep public reading only for content that is really meant to be public. If it is all public, tell me so and change nothing. Explain your decision and tell me how to deploy any change (`{deploy}` or Firebase console → {console}).",
        pl: "Reguły bezpieczeństwa {service} w pliku {file} (linia {line}) pozwalają każdemu bez logowania czytać {thingsPl}: `{rule}` (ścieżka: {pathPl}). Sprawdź, co moja aplikacja tam zapisuje. Jeśli cokolwiek jest osobiste (profile, wiadomości, adresy e-mail, prywatne pliki), zmień reguły tak, żeby czytać mógł tylko zalogowany właściciel (sprawdzaj jego uid), a publiczny odczyt zostaw tylko dla treści, które naprawdę mają być publiczne. Jeśli wszystko jest publiczne, napisz mi to i niczego nie zmieniaj. Wyjaśnij swoją decyzję i powiedz mi, jak wdrożyć ewentualne zmiany (`{deploy}` albo konsola Firebase → {console}).",
      },
      builder: {
        en: "Security check: my Firebase security rules for {service} let anyone read {things} without logging in (path: {path}). Check what the app stores there. If anything is personal, write rules so only the signed-in owner can read it, and keep public reading only for content meant to be public. Show me the complete updated rules to paste into Firebase console → {console}, or tell me if nothing needs to change.",
        pl: "Sprawdzenie bezpieczeństwa: reguły Firebase dla {service} pozwalają każdemu bez logowania czytać {thingsPl} (ścieżka: {pathPl}). Sprawdź, co aplikacja tam zapisuje. Jeśli cokolwiek jest osobiste, napisz reguły tak, żeby czytać mógł tylko zalogowany właściciel, a publiczny odczyt zostaw tylko dla treści, które mają być publiczne. Pokaż mi pełne, poprawione reguły do wklejenia w konsoli Firebase → {console} albo napisz, że nic nie trzeba zmieniać.",
      },
      agent: {
        en: "{file}:{line} lets anyone read {service} {things} without logging in (`{rule}`; path: {path}). 1) Find what the app stores there (look at the code that writes it). 2) If any of it is personal, restrict reading to the signed-in owner (check the user's uid), or move the private fields to a separate, protected path. 3) If it is all meant to be public, change nothing and tell me. 4) Don't deploy: show me the changes and leave the deploy (`{deploy}`) to me.",
        pl: "{file}:{line} pozwala każdemu bez logowania czytać {thingsPl} w {service} (`{rule}`; ścieżka: {pathPl}). 1) Ustal, co aplikacja tam zapisuje (zajrzyj do kodu, który to zapisuje). 2) Jeśli cokolwiek jest osobiste, ogranicz odczyt do zalogowanego właściciela (sprawdzaj jego uid) albo przenieś prywatne pola do osobnej, chronionej ścieżki. 3) Jeśli wszystko ma być publiczne, niczego nie zmieniaj i napisz mi to. 4) Nie wdrażaj: pokaż mi zmiany, a wdrożenie (`{deploy}`) zostaw mnie.",
      },
    },
  },
  references: [
    { label: "Firebase: Avoid insecure rules", url: "https://firebase.google.com/docs/rules/insecure-rules" },
    { label: "Firebase: Basic Security Rules (content-owner only access)", url: "https://firebase.google.com/docs/rules/basics" },
    { label: "Firebase: Get started with Cloud Firestore (test mode)", url: "https://firebase.google.com/docs/firestore/quickstart" },
    { label: "Firebase: API keys for Firebase services", url: "https://firebase.google.com/docs/projects/api-keys" },
    { label: "Firebase CLI: partial deploys", url: "https://firebase.google.com/docs/cli" },
    { label: "Simon Willison: Official statement from Tea (July 2025)", url: "https://simonwillison.net/2025/Jul/26/official-statement-from-tea/" },
    { label: "Engadget: Tea app suffers breach, exposing thousands of user images (July 2025)", url: "https://www.engadget.com/cybersecurity/tea-app-suffers-breach-exposing-thousands-of-user-images-190731414.html" },
  ],
  check(ctx) {
    const out: Finding[] = [];
    const { now } = ctx;
    const named = rulesNamedInConfig(ctx.files);
    for (const file of ctx.files) {
      if (TEST_DIR.test(file.path)) continue;
      const configured = named.has(file.path);
      // The content tells the two syntaxes apart: Firestore and Storage rules declare their service.
      if (configured || file.name.endsWith(".rules")) {
        const code = stripComments(file.content);
        const service = SERVICE.exec(code)?.[1];
        if (service) {
          out.push(...checkRulesFile(ctx, file, service === "firebase.storage" ? "storage" : "firestore", code, now));
          continue;
        }
      }
      if ((configured || extension(file.path) === "json") && DB_HINT_RULES.test(file.content) && DB_HINT_ACCESS.test(file.content)) {
        out.push(...checkDatabaseFile(ctx, file, stripComments(file.content), now));
      }
    }
    return out;
  },
};
