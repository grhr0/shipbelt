import { ignoreMatcher, type Gaps, type ScanResult, type SourceFile, type UnreadFile } from "@shipbelt/core";
import type { ScanNotes, SkippedFile } from "./protocol";

/**
 * What a scan didn't cover: files that were found but not checked (too large, couldn't be
 * unpacked or read), checks that crashed or timed out, and reading that stopped early
 * (too many files or megabytes). The summary sentence names them, so a clean result isn't
 * taken for a complete one.
 */
export function gapsOf(result: ScanResult, notes: ScanNotes): Gaps {
  return {
    unread: notes.tooLarge + notes.zipSkipped + notes.unreadable,
    failed: result.errors?.length ?? 0,
    truncated: notes.truncated || notes.capped,
  };
}

/**
 * The same gaps for the downloaded reports, which name each file that wasn't checked
 * (as the CLI's reports do) and say when reading stopped early.
 */
export function reportGaps(notes: ScanNotes): { unread: UnreadFile[]; truncated: boolean } {
  return {
    unread: notes.skipped.map(({ path, why }): UnreadFile => ({ path, reason: why === "too-large" ? "too-large" : "unreadable" })),
    truncated: notes.truncated || notes.capped,
  };
}

/**
 * Notes without the skipped files that a .shipbeltignore file among `files` excludes: the
 * user left those out on purpose, so they aren't "not checked". The counts follow the list.
 */
export function withoutShipbeltIgnored(notes: ScanNotes, files: readonly SourceFile[]): ScanNotes {
  const ignored = ignoreMatcher(files, ".shipbeltignore");
  const skipped = notes.skipped.filter((file) => !ignored(file.path));
  const count = (why: SkippedFile["why"]) => skipped.filter((file) => file.why === why).length;
  return { ...notes, skipped, tooLarge: count("too-large"), zipSkipped: count("zip"), unreadable: count("unreadable") };
}
