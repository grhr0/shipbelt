import { execFile } from "node:child_process";
import { existsSync, realpathSync, statSync } from "node:fs";
import { basename, delimiter, dirname, isAbsolute, join, relative } from "node:path";

export interface GitInfo {
  /** Tracked files under the scanned folder (submodules included), relative to it, with forward slashes. */
  tracked: Set<string>;
  /**
   * What git ignores under the scanned folder and doesn't track, relative to it, with
   * forward slashes. A folder that is ignored as a whole ends with "/".
   */
  ignored: Set<string>;
  /** The scanned folder relative to the repository root, e.g. `apps/web/` ("" at the root). */
  prefix: string;
}

const TIMEOUT_MS = 15_000;

interface Run {
  code: number;
  stdout: string;
}

/** `path` with symbolic links resolved, or as it is when that fails. */
export function real(path: string): string {
  try {
    return realpathSync(path);
  } catch {
    return path;
  }
}

/** Whether `path` is `folder` or inside it (both absolute). */
export function isInside(path: string, folder: string): boolean {
  const rel = relative(folder, path);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

/**
 * The git program to run, as an absolute path, or `null` when there is no trustworthy one.
 * A scanned project is untrusted, and it can put a program called git where a plain
 * PATH lookup would find it first: `npx` adds the project's node_modules/.bin to PATH,
 * and Windows looks in the current folder before PATH. So only absolute PATH entries
 * count, and never one inside a node_modules folder or one of the `untrusted` folders
 * (the scanned folder and the repository around it).
 */
export function trustedGit(untrusted: string[], pathEnv = process.env.PATH ?? "", platform = process.platform): string | null {
  const roots = untrusted.map(real);
  const names = platform === "win32" ? ["git.exe"] : ["git"];
  for (const entry of pathEnv.split(platform === "win32" ? ";" : delimiter)) {
    if (!entry || !isAbsolute(entry)) continue;
    const dir = real(entry);
    if (roots.some((root) => isInside(dir, root))) continue;
    if (dir.split(/[\\/]/).includes("node_modules") || entry.split(/[\\/]/).includes("node_modules")) continue;
    for (const name of names) {
      const candidate = join(dir, name);
      try {
        // On POSIX the execute bit matters; Windows has none to check.
        if (statSync(candidate).isFile() && (platform === "win32" || (statSync(candidate).mode & 0o111) !== 0)) return candidate;
      } catch {
        // Not here: try the next entry.
      }
    }
  }
  return null;
}

function git(program: string, cwd: string, args: string[]): Promise<Run> {
  return new Promise((resolve) => {
    execFile(
      program,
      // A scanned project is untrusted: make sure its git config can't start programs.
      ["-c", "core.fsmonitor=false", ...args],
      {
        cwd,
        timeout: TIMEOUT_MS,
        maxBuffer: 256 * 1024 * 1024,
        windowsHide: true,
        env: {
          ...process.env,
          GIT_OPTIONAL_LOCKS: "0",
          GIT_TERMINAL_PROMPT: "0",
          LC_ALL: "C",
          // Windows: programs that git starts aren't looked up in the scanned folder either.
          NoDefaultCurrentDirectoryInExePath: "1",
        },
      },
      (error, stdout) => {
        if (!error) return resolve({ code: 0, stdout: String(stdout) });
        const code = typeof (error as { code?: unknown }).code === "number" ? ((error as { code: number }).code) : -1;
        resolve({ code, stdout: String(stdout ?? "") });
      },
    );
  });
}

/** NUL-separated repository paths, made relative to the scanned folder (`prefix`). */
function relativePaths(stdout: string, prefix: string): Set<string> {
  const out = new Set<string>();
  for (const entry of stdout.split("\u0000")) {
    if (!entry) continue;
    const path = entry.replace(/\\/g, "/");
    if (!prefix) out.add(path);
    else if (path.startsWith(prefix)) out.add(path.slice(prefix.length));
  }
  return out;
}

export interface GitOptions {
  /** The PATH to look for git in (default: this process's PATH). */
  path?: string;
}

/**
 * The folder at or above `dir` that holds `.git` (a folder, or a file in a worktree or
 * submodule): the work tree git would find, or `null` when there is none.
 */
export function workTreeRoot(dir: string): string | null {
  for (let current = real(dir); ; ) {
    if (existsSync(join(current, ".git"))) return current;
    const parent = dirname(current);
    if (parent === current) return null;
    current = parent;
  }
}

/**
 * The git to run for `scanRoot`, or `null`. The whole repository around it is untrusted
 * (scanning one file or subfolder doesn't make the rest of the project safe), but the
 * folder shipbelt runs in isn't: from `/` or the home folder, every PATH entry is inside
 * it, and per-user installs (Git for Windows in AppData, Scoop, conda) live there. Outside
 * a repository git has nothing to say, so no program is run at all.
 */
function findGit(scanRoot: string, options: GitOptions): string | null {
  const repo = workTreeRoot(scanRoot);
  if (!repo) return null;
  return trustedGit([scanRoot, repo], options.path ?? process.env.PATH ?? "");
}

/** Where `dir` sits in its repository (`apps/web/`), or `null` outside a work tree. */
async function repoPrefix(program: string, dir: string): Promise<string | null> {
  const where = await git(program, dir, ["rev-parse", "--is-inside-work-tree", "--show-prefix"]);
  if (where.code !== 0) return null;
  const [inside, prefix = ""] = where.stdout.split("\n");
  return inside?.trim() === "true" ? prefix : null;
}

/**
 * What git knows about `dir`: which files are tracked or ignored, and where `dir` sits
 * in its repository. `null` when git is missing, `dir` is not inside a work tree, or
 * `dir` is ignored by the surrounding repository (then it isn't part of that repository).
 */
export async function gitInfo(dir: string, options: GitOptions = {}): Promise<GitInfo | null> {
  const program = findGit(dir, options);
  if (!program) return null;
  const prefix = await repoPrefix(program, dir);
  if (prefix === null) return null;

  if (prefix) {
    const ignored = await git(program, dir, ["check-ignore", "-q", "."]);
    if (ignored.code === 0) return null;
  }

  // --recurse-submodules: a file committed in a submodule is committed, not "not committed yet".
  const [list, others] = await Promise.all([
    git(program, dir, ["ls-files", "-z", "--cached", "--full-name", "--recurse-submodules"]),
    // --directory: an ignored folder (node_modules/) is one entry instead of thousands.
    git(program, dir, ["ls-files", "-z", "--others", "--ignored", "--exclude-standard", "--directory", "--full-name"]),
  ]);
  if (list.code !== 0 || others.code !== 0) return null;
  return { tracked: relativePaths(list.stdout, prefix), ignored: relativePaths(others.stdout, prefix), prefix };
}

/**
 * Git information for a single file, in the same shape as for a folder: the file is in
 * `tracked` when it is committed and in `ignored` when git ignores it (by any rule:
 * .gitignore files above it, .git/info/exclude, the user's own excludes file, or an
 * ignored folder around it). `null` when git can't tell.
 */
export async function gitFileInfo(file: string, options: GitOptions = {}): Promise<GitInfo | null> {
  const dir = dirname(file);
  const name = basename(file);
  const program = findGit(dir, options);
  if (!program) return null;
  const prefix = await repoPrefix(program, dir);
  if (prefix === null) return null;
  const [listed, ignored] = await Promise.all([
    git(program, dir, ["ls-files", "-z", "--cached", "--", name]),
    // Exit code 0: ignored, 1: not ignored (tracked files never count as ignored).
    git(program, dir, ["check-ignore", "-q", "--", name]),
  ]);
  if (listed.code !== 0 || (ignored.code !== 0 && ignored.code !== 1)) return null;
  return {
    tracked: new Set(listed.stdout ? [name] : []),
    ignored: new Set(ignored.code === 0 ? [name] : []),
    prefix,
  };
}
