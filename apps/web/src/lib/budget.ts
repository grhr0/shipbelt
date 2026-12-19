import { ignoreMatcher, type SourceFile } from "@shipbelt/core";
import { decodeText } from "./decode";
import { MAX_FILE_BYTES, MAX_FILES } from "./limits";
import { isUserIgnoreFile, USER_IGNORE } from "./paths";
import type { PickedFile, ScanNotes } from "./protocol";

/** Whether .shipbeltignore files (path and text) exclude a path; the ignore files themselves are always kept. */
export function userIgnoredBy(ignoreFiles: SourceFile[]): (path: string) => boolean {
  const ignored = ignoreMatcher(ignoreFiles, USER_IGNORE);
  return (path) => !isUserIgnoreFile(path) && ignored(path);
}

/**
 * The picked files without what a .shipbeltignore among them excludes, cut at MAX_FILES. A
 * chosen folder is capped here, after its .shipbeltignore files were read, so the files
 * they exclude don't use up the budget of the rest of the project.
 */
export async function withinBudget(picked: PickedFile[], notes: ScanNotes): Promise<PickedFile[]> {
  const ignoreFiles: SourceFile[] = [];
  for (const { path, file } of picked) {
    if (!isUserIgnoreFile(path) || file.size > MAX_FILE_BYTES) continue;
    try {
      const text = decodeText(new Uint8Array(await file.arrayBuffer()));
      if (text) ignoreFiles.push({ path, content: text });
    } catch {
      // Unreadable: reported when the files are read.
    }
  }
  const ignored = userIgnoredBy(ignoreFiles);
  const kept = picked.filter(({ path }) => !ignored(path));
  if (kept.length <= MAX_FILES) return kept;
  notes.truncated = true;
  return kept.slice(0, MAX_FILES);
}
