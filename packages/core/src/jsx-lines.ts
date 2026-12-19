/**
 * Where each line of a JSX or TSX file ends: among a JSX element's children, where `//`
 * is page text and only `{/* … *\/}` is a comment, or anywhere else (code, a tag between
 * its attributes, a string, a comment), where `//` is a comment.
 *
 * A small lexer, not a parser: it follows code, strings, template literals, regular
 * expressions, comments, JSX tags, their attributes and children, and `{…}` expressions
 * inside them. A `<` starts JSX only where an expression can start (after `(`, `=`, `?`,
 * `:`, `,`, `&&`, `=>`, `return` …), so `a < b` and `useState<string>()` stay code.
 */

const CODE = 0;
const TAG = 1;
const CHILDREN = 2;
const TEMPLATE = 3;

interface Frame {
  mode: number;
  /** Brackets open in this code frame. */
  depth: number;
  /** A `{…}` (or `${…}`) inside JSX or a template: its closing `}` returns to the frame below. */
  container: boolean;
}

/** Characters after which an expression starts, so `<` opens JSX. */
const JSX_BEFORE = new Set(["", "(", "[", "=", "?", ":", ",", "{", "}", "&", "|", "!", ";", ">"]);
/** The same for `/`, which starts a regular expression there. */
const REGEX_BEFORE = new Set([...JSX_BEFORE, "<", "+", "-", "*", "%", "~", "^"]);
const KEYWORD_BEFORE = new Set(["return", "yield", "await", "default", "case", "else", "do", "typeof", "void", "in", "of", "new", "delete", "throw"]);
const NAME_START = /[A-Za-z_$]/;
const NAME = /[\w$.:-]/;
const WORD = /[\w$]/;
const SPACE = /\s/;

/** The character and the word just before `i`, past whitespace. */
function before(text: string, i: number): { char: string; word: string } {
  let j = i - 1;
  while (j >= 0 && SPACE.test(text[j]!)) j--;
  if (j < 0) return { char: "", word: "" };
  let w = j;
  while (w >= 0 && WORD.test(text[w]!)) w--;
  return { char: text[j]!, word: text.slice(w + 1, j + 1) };
}

function expressionCanStart(text: string, i: number, chars: Set<string>): boolean {
  const { char, word } = before(text, i);
  if (word) return KEYWORD_BEFORE.has(word);
  return chars.has(char);
}

/** The end of a `'…'` or `"…"` string in code (at the end of its line if it is not closed). */
function skipString(text: string, i: number): number {
  const quote = text[i];
  for (let j = i + 1; j < text.length; j++) {
    const ch = text[j];
    if (ch === "\\") j++;
    else if (ch === quote) return j + 1;
    else if (ch === "\n") return j;
  }
  return text.length;
}

/** The end of a regular expression literal (at the end of its line if it is not closed). */
function skipRegex(text: string, i: number): number {
  let inClass = false;
  for (let j = i + 1; j < text.length; j++) {
    const ch = text[j];
    if (ch === "\\") j++;
    else if (ch === "\n") return j;
    else if (inClass) inClass = ch !== "]";
    else if (ch === "[") inClass = true;
    else if (ch === "/") return j + 1;
  }
  return text.length;
}

/**
 * The length of a JSX tag name at `i` (just after `<`), or 0 when the `<` starts TypeScript
 * generics instead (`<T,>(x: T) => x`, `<T extends object>`).
 */
function tagName(text: string, i: number): number {
  if (!NAME_START.test(text[i] ?? "")) return 0;
  let j = i + 1;
  while (j < text.length && NAME.test(text[j]!)) j++;
  let k = j;
  while (k < text.length && SPACE.test(text[k]!)) k++;
  if (text[k] === "," || /^extends\b/.test(text.slice(k, k + 8))) return 0;
  // `type F = <T>(x: T) => T`: a one-letter capital is a type parameter, not a component.
  if (j - i === 1 && /[A-Z]/.test(text[i]!) && text[j] === ">") return 0;
  return j - i;
}

/** For each line of `text`, 1 when the line ends among JSX children, else 0. */
export function jsxChildLines(text: string): Uint8Array {
  const lines: number[] = [];
  const stack: Frame[] = [{ mode: CODE, depth: 0, container: false }];
  const n = text.length;
  let i = 0;
  /** Move to `end`, past text that is never children (a string, a comment, a regular expression). */
  const skipTo = (end: number) => {
    for (let j = text.indexOf("\n", i); j !== -1 && j < end; j = text.indexOf("\n", j + 1)) lines.push(0);
    i = end;
  };
  const pop = () => {
    if (stack.length > 1) stack.pop();
  };
  while (i < n) {
    const ch = text[i]!;
    const top = stack[stack.length - 1]!;
    if (ch === "\n") {
      lines.push(top.mode === CHILDREN ? 1 : 0);
      i++;
      continue;
    }
    const next = text[i + 1];
    if (top.mode === TEMPLATE) {
      if (ch === "\\") i += next === "\n" ? 1 : 2;
      else if (ch === "`") (pop(), i++);
      else if (ch === "$" && next === "{") (stack.push({ mode: CODE, depth: 0, container: true }), (i += 2));
      else i++;
      continue;
    }
    if (top.mode === CHILDREN) {
      if (ch === "{") {
        stack.push({ mode: CODE, depth: 0, container: true });
        i++;
      } else if (ch === "<" && next === "/") {
        // `</p>` or `</>`: the element ends, and so do its children.
        const end = text.indexOf(">", i);
        pop();
        skipTo(end === -1 ? n : end + 1);
      } else if (ch === "<" && next === ">") {
        stack.push({ mode: CHILDREN, depth: 0, container: false });
        i += 2;
      } else if (ch === "<" && tagName(text, i + 1) > 0) {
        stack.push({ mode: TAG, depth: 0, container: false });
        i += 1 + tagName(text, i + 1);
      } else i++;
      continue;
    }
    if (top.mode === TAG) {
      if (ch === "/" && next === ">") {
        pop();
        i += 2;
      } else if (ch === ">") {
        pop();
        stack.push({ mode: CHILDREN, depth: 0, container: false });
        i++;
      } else if (ch === "{") {
        stack.push({ mode: CODE, depth: 0, container: true });
        i++;
      } else if (ch === '"' || ch === "'") {
        // Attribute strings have no escapes and may span lines.
        const end = text.indexOf(ch, i + 1);
        skipTo(end === -1 ? n : end + 1);
      } else if (ch === "/" && next === "/") {
        const end = text.indexOf("\n", i);
        i = end === -1 ? n : end;
      } else if (ch === "/" && next === "*") {
        const end = text.indexOf("*/", i + 2);
        skipTo(end === -1 ? n : end + 2);
      } else i++;
      continue;
    }
    // Code.
    if (ch === "/" && next === "/") {
      const end = text.indexOf("\n", i);
      i = end === -1 ? n : end;
    } else if (ch === "/" && next === "*") {
      const end = text.indexOf("*/", i + 2);
      skipTo(end === -1 ? n : end + 2);
    } else if (ch === "'" || ch === '"') {
      skipTo(skipString(text, i));
    } else if (ch === "`") {
      stack.push({ mode: TEMPLATE, depth: 0, container: false });
      i++;
    } else if (ch === "/" && expressionCanStart(text, i, REGEX_BEFORE)) {
      skipTo(skipRegex(text, i));
    } else if (ch === "<" && next === ">" && expressionCanStart(text, i, JSX_BEFORE)) {
      stack.push({ mode: CHILDREN, depth: 0, container: false });
      i += 2;
    } else if (ch === "<" && expressionCanStart(text, i, JSX_BEFORE) && tagName(text, i + 1) > 0) {
      stack.push({ mode: TAG, depth: 0, container: false });
      i += 1 + tagName(text, i + 1);
    } else {
      if (ch === "(" || ch === "[" || ch === "{") top.depth++;
      else if (ch === ")" || ch === "]" || ch === "}") {
        if (top.depth === 0 && top.container) pop();
        else top.depth = Math.max(0, top.depth - 1);
      }
      i++;
    }
  }
  lines.push(stack[stack.length - 1]!.mode === CHILDREN ? 1 : 0);
  return Uint8Array.from(lines);
}

let cached: { text: string; lines: Uint8Array } | undefined;

/** Whether the line of `index` ends among JSX children. */
export function endsAmongJsxChildren(text: string, index: number): boolean {
  if (cached?.text !== text) cached = { text, lines: jsxChildLines(text) };
  let line = 0;
  for (let j = text.indexOf("\n"); j !== -1 && j < index; j = text.indexOf("\n", j + 1)) line++;
  return cached.lines[line] === 1;
}
