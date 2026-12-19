import type { ErrorCode, Phase, ScanNotes, WorkerRequest, WorkerResponse } from "./protocol";
import type { ScanResult } from "@shipbelt/core";

export interface ScanHandlers {
  onProgress(phase: Phase, done: number, total: number): void;
  onDone(result: ScanResult, notes: ScanNotes): void;
  onError(code: ErrorCode, detail?: string): void;
}

export interface ScanHandle {
  cancel(): void;
}

/** Run one scan in a fresh Web Worker, so reading, unzipping and scanning never block the page. */
export function runScan(request: WorkerRequest, handlers: ScanHandlers): ScanHandle {
  const worker = new Worker(new URL("../worker/scan.worker.ts", import.meta.url), { type: "module", name: "shipbelt-scan" });
  let finished = false;
  const finish = () => {
    finished = true;
    worker.terminate();
  };
  worker.onmessage = (event: MessageEvent<WorkerResponse>) => {
    if (finished) return;
    const message = event.data;
    if (message.type === "progress") handlers.onProgress(message.phase, message.done, message.total);
    else if (message.type === "done") {
      finish();
      handlers.onDone(message.result, message.notes);
    } else {
      finish();
      handlers.onError(message.code, message.detail);
    }
  };
  worker.onerror = (event) => {
    if (finished) return;
    finish();
    handlers.onError("failed", event.message);
  };
  worker.postMessage(request);
  return { cancel: finish };
}
