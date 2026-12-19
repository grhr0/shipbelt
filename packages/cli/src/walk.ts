import { lstatSync, readdirSync, readFileSync, type Dirent } from "node:fs";
import { join } from "node:path";
import { ignoreMatcher, looksBinary, MAX_FILE_BYTES, shouldSkipPath, type SourceFile, type UnreadFile } from "@shipbelt/core";

/** Most files read from one folder. Bigger trees are cut off (and reported). */
export const MAX_FILES = 20_000;

export interface WalkResult {
  files: SourceFile[];
  /**
   * Files left out because of their size or read errors (binary files are simply not
   * scannable). Paths that a .shipbeltignore file excludes aren't listed: the user chose
   * not to scan them.
   */
  unread: UnreadFile[];
  /** True when MAX_FILES was reached and the rest of the tree was not read. */
  truncated: boolean;
}

/**
 * Sub-paths that `shouldSkipPath` lets through inside skipped caches (e.g. `.next/static/`
 * inside `.next/`). Probing them decides whether descending into a folder can find
 * anything, without repeating the rules of `shouldSkipPath` here.
 */
const PROBES = ["f.js", "static/f.js", "public/f.js", "client/f.js", "output/client/f.js", "output/static/f.js"];

function worthDescending(dir: string): boolean {
  return PROBES.some((probe) => !shouldSkipPath(`${dir}/${probe}`));
}

const USER_IGNORE = ".shipbeltignore";

/**
 * Read every file under `root` that shipbelt can scan. Paths are relative to `root`
 * with forward slashes. Symbolic links are never followed, dependency and cache
 * folders are not entered, and binary or very large files are not read. What a
 * .shipbeltignore file excludes is left out while walking, so it doesn't use up the
 * MAX_FILES budget of the rest of the project.
 * Throws when `root` itself can't be read: then nothing could be scanned at all.
 */
export function walk(root: string, maxFiles = MAX_FILES): WalkResult {
  const files: SourceFile[] = [];
  /** Unread files and folders; `folder` marks a folder, which ignore rules match with a trailing "/". */
  const unread: (UnreadFile & { folder?: boolean })[] = [];
  let truncated = false;
  /** The .shipbeltignore files found so far: a folder's own is read before anything else in it. */
  const ignoreFiles: SourceFile[] = [];
  let userIgnored: (path: string) => boolean = () => false;

  /** Read one file into `files`, or note why it couldn't be read. */
  const read = (abs: string, relPath: string): SourceFile | undefined => {
    try {
      const size = lstatSync(abs).size;
      if (size > MAX_FILE_BYTES) {
        unread.push({ path: relPath, reason: "too-large" });
        return undefined;
      }
      const content = readFileSync(abs, "utf8");
      if (looksBinary(content)) return undefined;
      const file = { path: relPath, content };
      files.push(file);
      return file;
    } catch {
      unread.push({ path: relPath, reason: "unreadable" });
      return undefined;
    }
  };

  const visit = (dir: string, rel: string) => {
    let entries: Dirent[];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      if (!rel) throw error;
      unread.push({ path: rel, reason: "unreadable", folder: true });
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    const own = entries.find((entry) => entry.name === USER_IGNORE && entry.isFile());
    const ownPath = rel ? `${rel}/${USER_IGNORE}` : USER_IGNORE;
    if (own && files.length < maxFiles) {
      const file = read(join(dir, USER_IGNORE), ownPath);
      if (file) {
        ignoreFiles.push(file);
        userIgnored = ignoreMatcher(ignoreFiles, USER_IGNORE);
      }
    }
    for (const entry of entries) {
      if (truncated) return;
      if (entry === own) continue;
      const relPath = rel ? `${rel}/${entry.name}` : entry.name;
      const abs = join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (worthDescending(relPath) && !userIgnored(`${relPath}/`)) visit(abs, relPath);
        continue;
      }
      if (!entry.isFile()) continue;
      if (shouldSkipPath(relPath) || userIgnored(relPath)) continue;
      if (files.length >= maxFiles) {
        truncated = true;
        return;
      }
      read(abs, relPath);
    }
  };

  visit(root, "");
  // The scan applies .shipbeltignore again; a folder it excludes mustn't be reported as "not checked" either.
  return {
    files,
    unread: unread.filter((entry) => !userIgnored(entry.folder ? `${entry.path}/` : entry.path)).map(({ path, reason }) => ({ path, reason })),
    truncated,
  };
}
