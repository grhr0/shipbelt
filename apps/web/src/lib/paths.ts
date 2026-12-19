/**
 * The single top-level folder shared by every path ("my-app/" in "my-app/src/main.tsx"),
 * or "" when there is none. ZIP downloads and picked folders usually have one.
 */
export function commonRoot(paths: readonly string[]): string {
  let root: string | undefined;
  for (const path of paths) {
    const slash = path.indexOf("/");
    if (slash <= 0) return "";
    const first = path.slice(0, slash + 1);
    if (root === undefined) root = first;
    else if (first !== root) return "";
  }
  return root ?? "";
}

/** Forward slashes, no leading "./" or "/". */
export function cleanPath(path: string): string {
  return path.replace(/\\/g, "/").replace(/^(\.\/|\/)+/, "");
}

/** The file where users list what shipbelt should leave out. */
export const USER_IGNORE = ".shipbeltignore";

/** True for a .shipbeltignore file in any folder. */
export function isUserIgnoreFile(path: string): boolean {
  return path === USER_IGNORE || path.endsWith(`/${USER_IGNORE}`);
}

/** True for paths that try to climb out of the project ("../x") or are empty. */
export function isUnsafePath(path: string): boolean {
  return path === "" || path.split("/").some((segment) => segment === "..");
}

/** Archive formats people may drop instead of a ZIP (the browser can only unpack ZIP). */
const ARCHIVE = /\.(zip|rar|7z|tar|tgz|gz|bz2|xz|tbz2?|txz)$/i;

/** True for a file name that looks like an archive of any format, ZIP included. */
export function isArchiveName(name: string): boolean {
  return ARCHIVE.test(name);
}
