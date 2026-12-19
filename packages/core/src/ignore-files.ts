import ignore, { type Ignore } from "ignore";
import { baseName, normalizePath } from "./classify.js";
import type { SourceFile } from "./types.js";

/**
 * Matches git's rules closely enough for our purpose: ignore files in any folder apply
 * to the paths below it, deeper files win, negation and directories work, and nothing
 * inside an ignored folder can be brought back. `files` are the ignore files themselves
 * (paths relative to the project, forward slashes); a tested folder path ends with "/".
 * The same rules as `scan` applies to .gitignore (when git can't be asked) and
 * .shipbeltignore, for callers that need them before scanning (e.g. to leave a file the
 * user excluded out of the "not checked" list).
 */
export function ignoreMatcher(files: readonly Pick<SourceFile, "path" | "content">[], fileName: string): (path: string) => boolean {
  const levels: { dir: string; ig: Ignore }[] = [];
  for (const file of files) {
    const path = normalizePath(file.path);
    if (baseName(path) !== fileName) continue;
    const dir = path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "";
    levels.push({ dir, ig: ignore().add(file.content) });
  }
  if (levels.length === 0) return () => false;
  levels.sort((a, b) => a.dir.length - b.dir.length);
  /** One path (a folder ends with "/") against every level above it; the deepest answer wins. */
  const decide = (path: string) => {
    let ignored = false;
    for (const { dir, ig } of levels) {
      if (dir && !path.startsWith(dir + "/")) continue;
      const rel = dir ? path.slice(dir.length + 1) : path;
      if (!rel) continue;
      const result = ig.test(rel);
      if (result.ignored) ignored = true;
      else if (result.unignored) ignored = false;
    }
    return ignored;
  };
  return (path: string) => {
    for (let i = path.indexOf("/"); i !== -1; i = path.indexOf("/", i + 1)) {
      if (decide(path.slice(0, i + 1))) return true;
    }
    return decide(path);
  };
}
