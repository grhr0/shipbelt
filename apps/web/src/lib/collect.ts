import { ignoreMatcher, shouldSkipPath, SKIPPED_DIRS } from "@shipbelt/core";
import { MAX_FILE_BYTES, MAX_FILES } from "./limits";
import { cleanPath, commonRoot, isArchiveName, isUnsafePath, isUserIgnoreFile, USER_IGNORE } from "./paths";
import type { CollectNotes, PickedFile, SkippedFile } from "./protocol";

/**
 * What the user gave us: a set of files to read, one ZIP to unpack (in the worker), or
 * one archive in a format the browser can't unpack (.rar, .7z, .tar.gz …).
 */
export type Collected =
  | { kind: "files"; name: string; files: PickedFile[]; notes: CollectNotes; fromFolder: boolean }
  | { kind: "zip"; name: string; file: File }
  | { kind: "archive"; name: string };

export function isZip(file: File): boolean {
  return /\.zip$/i.test(file.name) || file.type === "application/zip" || file.type === "application/x-zip-compressed";
}

/**
 * Keeps the files worth reading; never looks inside node_modules, .git, binaries or lock
 * files, nor at what a .shipbeltignore read so far excludes. With `capped` off the scan
 * worker applies MAX_FILES, after it has read the .shipbeltignore files.
 */
class Picker {
  files: PickedFile[] = [];
  tooLarge = 0;
  truncated = false;
  skipped: SkippedFile[] = [];
  /** Places taken by files that were accepted but not added yet (folder walks run in parallel). */
  private reserved = 0;
  private readonly ignoreFiles: { path: string; content: string }[] = [];
  /** Whether a path (a folder ends with "/") is excluded by the .shipbeltignore files read so far. */
  ignored: (path: string) => boolean = () => false;

  constructor(private readonly capped = true) {}

  addIgnoreFile(path: string, content: string): void {
    this.ignoreFiles.push({ path, content });
    this.ignored = ignoreMatcher(this.ignoreFiles, USER_IGNORE);
  }

  /** Whether a file at this path should be read. Call before touching the file; then `add` or `release`. */
  wants(path: string): boolean {
    if (this.truncated || isUnsafePath(path) || shouldSkipPath(path)) return false;
    if (this.ignored(path) && !isUserIgnoreFile(path)) return false;
    if (this.capped && this.reserved >= MAX_FILES) {
      this.truncated = true;
      return false;
    }
    this.reserved++;
    return true;
  }

  add(path: string, file: File): void {
    if (file.size > MAX_FILE_BYTES) {
      this.tooLarge++;
      this.skipped.push({ path, why: "too-large" });
      this.reserved--;
    } else this.files.push({ path, file });
  }

  release(): void {
    this.reserved--;
  }

  get notes(): CollectNotes {
    return { truncated: this.truncated, tooLarge: this.tooLarge, skipped: this.skipped };
  }
}

/** Junk that archivers add next to the project (macOS resource forks). */
function isArchiveJunk(path: string): boolean {
  return /(^|\/)__MACOSX\//.test(path) || /(^|\/)\.DS_Store$/.test(path);
}

/** Files from `<input type="file" webkitdirectory>` or a plain file input. */
export function fromFileList(list: FileList | readonly File[]): Collected | null {
  const all = Array.from(list);
  const first = all[0];
  if (!first) return null;
  if (all.length === 1 && !first.webkitRelativePath) {
    if (isZip(first)) return { kind: "zip", name: first.name, file: first };
    if (isArchiveName(first.name)) return { kind: "archive", name: first.name };
  }
  const withPaths = all
    .map((file) => ({ file, path: cleanPath(file.webkitRelativePath || file.name) }))
    .filter((f) => !isArchiveJunk(f.path));
  const root = commonRoot(withPaths.map((f) => f.path));
  // The file contents can't be read here: the scan worker reads the .shipbeltignore files, then applies MAX_FILES.
  const picker = new Picker(false);
  for (const { file, path } of withPaths) {
    const rel = path.slice(root.length);
    if (picker.wants(rel)) picker.add(rel, file);
  }
  const fromFolder = Boolean(first.webkitRelativePath);
  const name = root ? root.slice(0, -1) : all.length === 1 ? first.name : "";
  return { kind: "files", name, files: picker.files, notes: picker.notes, fromFolder };
}

/** One dropped item. Entries must be taken during the drop event, so this is collected synchronously. */
export interface DropItem {
  entry: FileSystemEntry | null;
  file: File | null;
}

export function takeDropItems(dataTransfer: DataTransfer): DropItem[] {
  const out: DropItem[] = [];
  const items = Array.from(dataTransfer.items ?? []).filter((item) => item.kind === "file");
  if (items.length > 0) {
    for (const item of items) {
      const entry = typeof item.webkitGetAsEntry === "function" ? item.webkitGetAsEntry() : null;
      out.push({ entry, file: item.getAsFile() });
    }
    return out;
  }
  for (const file of Array.from(dataTransfer.files)) out.push({ entry: null, file });
  return out;
}

function readEntries(dir: FileSystemDirectoryEntry): Promise<FileSystemEntry[]> {
  const reader = dir.createReader();
  const all: FileSystemEntry[] = [];
  return new Promise((resolve, reject) => {
    // Chrome hands out at most 100 entries per call: keep asking until it returns none.
    const next = () =>
      reader.readEntries((batch) => {
        if (batch.length === 0) resolve(all);
        else {
          all.push(...batch);
          next();
        }
      }, reject);
    next();
  });
}

function fileOf(entry: FileSystemFileEntry): Promise<File> {
  return new Promise((resolve, reject) => entry.file(resolve, reject));
}

function isDirectory(entry: FileSystemEntry): entry is FileSystemDirectoryEntry {
  return entry.isDirectory;
}

function isFile(entry: FileSystemEntry): entry is FileSystemFileEntry {
  return entry.isFile;
}

/**
 * Files from a drag and drop. A dropped folder is walked recursively, but folders like
 * node_modules and .git are never opened. `onFound` reports progress while walking.
 */
export async function fromDropItems(items: readonly DropItem[], onFound: (count: number) => void): Promise<Collected | null> {
  const only = items.length === 1 ? items[0] : undefined;
  if (only?.file && (!only.entry || only.entry.isFile)) {
    if (isZip(only.file)) return { kind: "zip", name: only.file.name, file: only.file };
    if (isArchiveName(only.file.name)) return { kind: "archive", name: only.file.name };
  }
  const singleFolder = only?.entry && isDirectory(only.entry) ? only.entry : null;
  const picker = new Picker();

  const walk = async (entry: FileSystemEntry, path: string): Promise<void> => {
    if (picker.truncated) return;
    if (isFile(entry)) {
      if (!picker.wants(path)) return;
      try {
        picker.add(path, await fileOf(entry));
        onFound(picker.files.length);
      } catch {
        // Unreadable (removed or no permission): leave it out.
        picker.release();
      }
      return;
    }
    if (!isDirectory(entry)) return;
    if (path && SKIPPED_DIRS.has(entry.name)) return;
    let children: FileSystemEntry[];
    try {
      children = await readEntries(entry);
    } catch {
      return;
    }
    const childPath = (child: FileSystemEntry) => (path ? `${path}/${child.name}` : child.name);
    // The folder's own .shipbeltignore first: what it excludes isn't opened and doesn't count toward MAX_FILES.
    const own = children.find((child) => isFile(child) && child.name === USER_IGNORE);
    if (own && isFile(own)) {
      try {
        picker.addIgnoreFile(childPath(own), await (await fileOf(own)).text());
      } catch {
        // Unreadable: the scan does without it.
      }
    }
    const kept = children.filter((child) => !isDirectory(child) || !picker.ignored(`${childPath(child)}/`));
    // Files of one folder in parallel, sub-folders one after another.
    await Promise.all(kept.filter(isFile).map((child) => walk(child, childPath(child))));
    for (const child of kept.filter(isDirectory)) await walk(child, childPath(child));
  };

  // A folder's contents dropped as several items: a .shipbeltignore among them applies to
  // the others, so it is read first, and the folders it excludes aren't opened.
  if (!singleFolder) {
    for (const item of items) {
      const name = item.entry?.name ?? item.file?.name;
      if (name !== USER_IGNORE || (item.entry && !isFile(item.entry))) continue;
      try {
        const file = item.entry && isFile(item.entry) ? await fileOf(item.entry) : item.file;
        if (file) picker.addIgnoreFile(USER_IGNORE, await file.text());
      } catch {
        // Unreadable: the scan does without it.
      }
      break;
    }
  }
  for (const item of items) {
    if (picker.truncated) break;
    if (item.entry) {
      if (item.entry !== singleFolder && isDirectory(item.entry) && picker.ignored(`${cleanPath(item.entry.name)}/`)) continue;
      // A single dropped folder is the project root: its own name is not part of the paths.
      await walk(item.entry, item.entry === singleFolder ? "" : cleanPath(item.entry.name));
    } else if (item.file) {
      const path = cleanPath(item.file.name);
      if (picker.wants(path)) picker.add(path, item.file);
    }
  }
  const name = singleFolder ? singleFolder.name : only?.file?.name ?? "";
  return { kind: "files", name, files: picker.files, notes: picker.notes, fromFolder: Boolean(singleFolder) };
}
