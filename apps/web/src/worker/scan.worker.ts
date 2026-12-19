/**
 * Reads the picked files (or unpacks the ZIP) and runs the shipbelt scan, off the main
 * thread. Everything stays in memory in this tab: the page's CSP forbids any network use.
 */
import { sampleProject, scan, shouldSkipPath, type SourceFile } from "@shipbelt/core";
import { userIgnoredBy, withinBudget } from "../lib/budget";
import { decodeText } from "../lib/decode";
import { MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES, MAX_ZIP_BYTES } from "../lib/limits";
import { withoutShipbeltIgnored } from "../lib/notes";
import { cleanPath, commonRoot, isArchiveName, isUnsafePath, isUserIgnoreFile } from "../lib/paths";
import type { PickedFile, Phase, ScanNotes, WorkerRequest, WorkerResponse } from "../lib/protocol";
import { extractZipEntry, NotZipError, readZipEntries } from "../lib/zip";

/** The parts of DedicatedWorkerGlobalScope we use (the app is type-checked with the DOM library). */
interface WorkerScope {
  onmessage: ((event: MessageEvent<WorkerRequest>) => void) | null;
  postMessage(message: WorkerResponse): void;
}

const scope = self as unknown as WorkerScope;
const post = (message: WorkerResponse) => scope.postMessage(message);

/** Progress messages at most this often. */
const PROGRESS_INTERVAL_MS = 80;

function progressReporter(phase: Phase, total: number) {
  let last = 0;
  return (done: number) => {
    const now = Date.now();
    if (done === total || now - last >= PROGRESS_INTERVAL_MS) {
      last = now;
      post({ type: "progress", phase, done, total });
    }
  };
}

function emptyNotes(): ScanNotes {
  return { truncated: false, tooLarge: 0, skipped: [], binary: 0, capped: false, zipSkipped: 0, unreadable: 0 };
}

function finish(files: SourceFile[], notes: ScanNotes): void {
  if (files.length === 0) {
    post({ type: "error", code: "empty" });
    return;
  }
  post({ type: "progress", phase: "scanning", done: 0, total: files.length });
  // A dropped folder carries no git information: the .env rule falls back to .gitignore.
  const result = scan(files, { gitTracked: null });
  // Files the user excluded in .shipbeltignore aren't "not checked": they were left out on purpose.
  post({ type: "done", result, notes: withoutShipbeltIgnored(notes, files) });
}

const READ_BATCH = 24;

async function readPicked(all: PickedFile[], notes: ScanNotes): Promise<SourceFile[]> {
  const picked = await withinBudget(all, notes);
  const files: SourceFile[] = [];
  const report = progressReporter("reading", picked.length);
  let budget = MAX_TOTAL_BYTES;
  let done = 0;
  for (let i = 0; i < picked.length; i += READ_BATCH) {
    const batch: PickedFile[] = [];
    for (const item of picked.slice(i, i + READ_BATCH)) {
      if (item.file.size > budget) {
        notes.capped = true;
        continue;
      }
      budget -= item.file.size;
      batch.push(item);
    }
    const texts = await Promise.all(
      batch.map(async ({ file, path }) => {
        try {
          return decodeText(new Uint8Array(await file.arrayBuffer()));
        } catch {
          notes.unreadable++;
          notes.skipped.push({ path, why: "unreadable" });
          return undefined;
        }
      }),
    );
    texts.forEach((text, j) => {
      if (text === null) notes.binary++;
      else if (text !== undefined) files.push({ path: batch[j]!.path, content: text });
    });
    done = Math.min(picked.length, i + READ_BATCH);
    report(done);
  }
  return files;
}

async function readZip(file: File, notes: ScanNotes): Promise<SourceFile[] | null> {
  if (file.size > MAX_ZIP_BYTES) {
    post({ type: "error", code: "zip-too-large", detail: String(file.size) });
    return null;
  }
  const data = new Uint8Array(await file.arrayBuffer());
  let entries;
  try {
    entries = readZipEntries(data);
  } catch (error) {
    if (error instanceof NotZipError || error instanceof RangeError) {
      post({ type: "error", code: "not-zip" });
      return null;
    }
    throw error;
  }

  const named = entries
    .map((entry) => ({ entry, path: cleanPath(entry.name) }))
    .filter(({ path }) => !path.endsWith("/") && !/(^|\/)__MACOSX\//.test(path) && !/(^|\/)\.DS_Store$/.test(path));
  // GitHub and most tools put everything in one top-level folder ("my-app-main/").
  const root = commonRoot(named.map((n) => n.path));
  // .shipbeltignore files first: what they exclude doesn't count toward MAX_FILES.
  const ignoreFiles: SourceFile[] = [];
  for (const { entry, path: full } of named) {
    const path = full.slice(root.length);
    if (!isUserIgnoreFile(path) || isUnsafePath(path) || entry.size > MAX_FILE_BYTES) continue;
    const bytes = extractZipEntry(data, entry);
    const text = bytes ? decodeText(bytes) : null;
    if (text) ignoreFiles.push({ path, content: text });
  }
  const ignored = userIgnoredBy(ignoreFiles);
  const wanted: { path: string; entry: (typeof named)[number]["entry"] }[] = [];
  let budget = MAX_TOTAL_BYTES;
  for (const { entry, path: full } of named) {
    const path = full.slice(root.length);
    if (isUnsafePath(path) || shouldSkipPath(path) || ignored(path)) continue;
    // Declared sizes are checked before anything is unpacked.
    if (entry.size > MAX_FILE_BYTES) {
      notes.tooLarge++;
      notes.skipped.push({ path, why: "too-large" });
      continue;
    }
    if (wanted.length >= MAX_FILES) {
      notes.truncated = true;
      break;
    }
    if (entry.size > budget) {
      notes.capped = true;
      continue;
    }
    budget -= entry.size;
    wanted.push({ path, entry });
  }
  // A download bundle that wraps the real project ZIP: say so instead of "no files to check".
  if (wanted.length === 0 && named.some(({ path }) => isArchiveName(path))) {
    post({ type: "error", code: "nested-zip" });
    return null;
  }

  const files: SourceFile[] = [];
  const report = progressReporter("unzipping", wanted.length);
  wanted.forEach(({ path, entry }, i) => {
    const bytes = extractZipEntry(data, entry);
    if (!bytes) {
      notes.zipSkipped++;
      notes.skipped.push({ path, why: "zip" });
    } else {
      const text = decodeText(bytes);
      if (text === null) notes.binary++;
      else files.push({ path, content: text });
    }
    report(i + 1);
  });
  return files;
}

async function handle(request: WorkerRequest): Promise<void> {
  if (request.type === "sample") {
    finish(sampleProject(), emptyNotes());
    return;
  }
  if (request.type === "files") {
    const notes = { ...emptyNotes(), ...request.notes };
    finish(await readPicked(request.files, notes), notes);
    return;
  }
  const notes = emptyNotes();
  const files = await readZip(request.file, notes);
  if (files) finish(files, notes);
}

scope.onmessage = (event) => {
  handle(event.data).catch((error: unknown) => {
    post({ type: "error", code: "failed", detail: error instanceof Error ? error.message : String(error) });
  });
};
