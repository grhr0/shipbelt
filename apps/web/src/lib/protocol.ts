import type { ScanResult } from "@shipbelt/core";

/** A file picked by the user, with its path inside the project (forward slashes, no leading folder). */
export interface PickedFile {
  path: string;
  file: File;
}

/** A file that was found but not read, and why. The downloaded reports name these, as the CLI's do. */
export interface SkippedFile {
  /** Path inside the project (forward slashes). */
  path: string;
  /** "too-large": above MAX_FILE_BYTES; "zip": couldn't be unpacked safely; "unreadable": the browser couldn't read it. */
  why: "too-large" | "zip" | "unreadable";
}

/** What the collection step left out before anything was read. */
export interface CollectNotes {
  /** More than MAX_FILES files: the rest were not read. */
  truncated: boolean;
  /** Files above MAX_FILE_BYTES. */
  tooLarge: number;
  /** The files behind the counts (`tooLarge` here; `zipSkipped` and `unreadable` in ScanNotes), by path. */
  skipped: SkippedFile[];
}

export type WorkerRequest =
  | { type: "files"; files: PickedFile[]; notes: CollectNotes }
  | { type: "zip"; file: File }
  | { type: "sample" };

export interface ScanNotes extends CollectNotes {
  /** Files that turned out to be binary. */
  binary: number;
  /** The MAX_TOTAL_BYTES budget ran out; the remaining files were skipped. */
  capped: boolean;
  /** ZIP entries skipped because they unpacked to more than they declared, used an unknown method or were encrypted. */
  zipSkipped: number;
  /** Files the browser refused to read (moved, deleted or no permission). */
  unreadable: number;
}

export type Phase = "reading" | "unzipping" | "scanning";

/**
 * `archive`: a non-ZIP archive was given; `nested-zip`: a ZIP that holds only archives.
 * Both would otherwise end up as the misleading "no files to check".
 */
export type ErrorCode = "not-zip" | "zip-too-large" | "empty" | "archive" | "nested-zip" | "failed";

export type WorkerResponse =
  | { type: "progress"; phase: Phase; done: number; total: number }
  | { type: "done"; result: ScanResult; notes: ScanNotes }
  | { type: "error"; code: ErrorCode; detail?: string };
