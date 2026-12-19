import { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import { countBySeverity, fill, SAMPLE_NAME, summarySentence, type Lang, type ScanResult } from "@shipbelt/core";
import { DropZone, type DropZoneHandle } from "./components/DropZone";
import { Footer } from "./components/Footer";
import { Header } from "./components/Header";
import { Hero } from "./components/Hero";
import { AlertIcon } from "./components/Icons";
import { Checks, HowItWorks, Tools } from "./components/Landing";
import type { ScanSource } from "./components/Results";
import { phaseLabel, ScanStatus, type WorkPhase } from "./components/ScanStatus";
import { APP, tr } from "./i18n";
import { fromDropItems, fromFileList, takeDropItems, type Collected } from "./lib/collect";
import { megabytes } from "./lib/format";
import { gapsOf } from "./lib/notes";
import { initialLang, rememberLang } from "./lib/lang";
import { MAX_ZIP_BYTES } from "./lib/limits";
import type { ErrorCode, ScanNotes } from "./lib/protocol";
import { runScan, type ScanHandle } from "./lib/scanner";

/**
 * The report view (with every rule's texts) and the report renderers are only needed
 * after a scan, so the start page loads without them. A scan starts loading them early.
 */
const loadResults = () => import("./components/Results");
const Results = lazy(() => loadResults().then((module) => ({ default: module.Results })));
const Downloads = lazy(() => import("./components/Downloads").then((module) => ({ default: module.Downloads })));

type View =
  | { kind: "idle" }
  | { kind: "working"; phase: WorkPhase; done: number; total: number }
  | { kind: "done"; result: ScanResult; notes: ScanNotes; source: ScanSource }
  | { kind: "error"; code: ErrorCode; detail?: string };

function hasFiles(event: DragEvent): boolean {
  return Array.from(event.dataTransfer?.types ?? []).includes("Files");
}

function projectName(collected: Collected): string {
  return collected.kind === "zip" ? collected.name.replace(/\.zip$/i, "") : collected.name;
}

/**
 * The report gets its own history entry, so the browser's Back button (or a phone's back
 * gesture) returns to the start page instead of leaving the site and losing the report.
 */
const REPORT_STATE = "shipbelt-report";

function onReportEntry(): boolean {
  return (window.history.state as { view?: string } | null)?.view === REPORT_STATE;
}

export function App() {
  const [lang, setLang] = useState<Lang>(initialLang);
  const [view, setView] = useState<View>({ kind: "idle" });
  const [dragging, setDragging] = useState(false);
  const [announcement, setAnnouncement] = useState("");
  const scanHandle = useRef<ScanHandle | null>(null);
  /** Bumped by every new scan and by Cancel, so late results of an old one are ignored. */
  const generation = useRef(0);
  const dropZone = useRef<DropZoneHandle>(null);
  const focusAfterReset = useRef(false);
  /** The last report, so Forward after Back can bring it back. */
  const lastReport = useRef<Extract<View, { kind: "done" }> | null>(null);
  const busy = view.kind === "working";
  const viewRef = useRef(view);
  viewRef.current = view;
  // Callbacks of a running scan speak in the current language: they read it through a ref.
  const langRef = useRef(lang);
  langRef.current = lang;

  useEffect(() => {
    document.documentElement.lang = lang;
    document.title = tr(APP.meta.title, lang);
  }, [lang]);

  const changeLang = (next: Lang) => {
    setLang(next);
    rememberLang(next);
  };

  const announce = (text: string) => setAnnouncement(text);

  const startScan = useCallback(
    (request: Parameters<typeof runScan>[0], source: ScanSource, firstPhase: WorkPhase, gen: number) => {
      setView({ kind: "working", phase: firstPhase, done: 0, total: 0 });
      void loadResults();
      let lastPhase: WorkPhase = firstPhase;
      scanHandle.current = runScan(request, {
        onProgress(phase, done, total) {
          if (gen !== generation.current) return;
          if (phase !== lastPhase) {
            lastPhase = phase;
            announce(phaseLabel(phase, langRef.current));
          }
          setView({ kind: "working", phase, done, total });
        },
        onDone(result, notes) {
          if (gen !== generation.current) return;
          scanHandle.current = null;
          setView({ kind: "done", result, notes, source });
        },
        onError(code, detail) {
          if (gen !== generation.current) return;
          scanHandle.current = null;
          setView({ kind: "error", code, ...(detail ? { detail } : {}) });
        },
      });
    },
    [],
  );

  const scanCollected = useCallback(
    (collected: Collected | null, gen: number) => {
      if (gen !== generation.current) return;
      if (!collected) {
        setView({ kind: "error", code: "empty" });
        return;
      }
      if (collected.kind === "archive") {
        setView({ kind: "error", code: "archive" });
        return;
      }
      const source: ScanSource = { type: "project", name: projectName(collected) };
      if (collected.kind === "zip") {
        if (collected.file.size > MAX_ZIP_BYTES) {
          setView({ kind: "error", code: "zip-too-large", detail: String(collected.file.size) });
          return;
        }
        announce(phaseLabel("unzipping", langRef.current));
        startScan({ type: "zip", file: collected.file }, source, "unzipping", gen);
      } else {
        announce(phaseLabel("reading", langRef.current));
        startScan({ type: "files", files: collected.files, notes: collected.notes }, source, "reading", gen);
      }
    },
    [startScan],
  );

  const onFiles = useCallback(
    (list: FileList, asZip: boolean) => {
      if (scanHandle.current) return;
      const gen = ++generation.current;
      const single = list.length === 1 ? list[0] : undefined;
      // Whatever its name, a file chosen with "Choose a ZIP" is opened as a ZIP.
      const collected: Collected | null = asZip && single ? { kind: "zip", name: single.name, file: single } : fromFileList(list);
      scanCollected(collected, gen);
    },
    [scanCollected],
  );

  const onSample = () => {
    if (busy) return;
    const gen = ++generation.current;
    announce(phaseLabel("sample", lang));
    startScan({ type: "sample" }, { type: "sample", name: SAMPLE_NAME }, "sample", gen);
  };

  const cancel = () => {
    generation.current++;
    scanHandle.current?.cancel();
    scanHandle.current = null;
    setView({ kind: "idle" });
    announce(tr(APP.status.cancelled, lang));
    focusAfterReset.current = true;
  };

  const resetNow = useCallback(() => {
    generation.current++;
    scanHandle.current?.cancel();
    scanHandle.current = null;
    setView({ kind: "idle" });
    focusAfterReset.current = true;
  }, []);

  // Leaving the report through the page's own button goes back in history too, so the
  // report entry doesn't stay behind (Back would then show an empty start page twice).
  const reset = () => {
    if (onReportEntry()) window.history.back();
    else resetNow();
  };

  useEffect(() => {
    // After a reload the report is gone, but the history entry still says it is shown.
    if (onReportEntry()) window.history.replaceState(null, "");
    const onPopState = () => {
      if (onReportEntry()) {
        if (viewRef.current.kind !== "done" && lastReport.current) setView(lastReport.current);
      } else if (viewRef.current.kind !== "idle") {
        resetNow();
      }
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, [resetNow]);

  // Drag and drop anywhere on the page. Without this, a file dropped next to the drop
  // zone would make the browser open (or download) it instead.
  const dragDepth = useRef(0);
  useEffect(() => {
    const onDragEnter = (event: DragEvent) => {
      if (!hasFiles(event)) return;
      event.preventDefault();
      dragDepth.current++;
      if (viewRef.current.kind !== "working") setDragging(true);
    };
    const onDragOver = (event: DragEvent) => {
      if (!hasFiles(event)) return;
      event.preventDefault();
      if (event.dataTransfer) event.dataTransfer.dropEffect = viewRef.current.kind === "working" ? "none" : "copy";
    };
    const onDragLeave = (event: DragEvent) => {
      if (!hasFiles(event)) return;
      dragDepth.current = Math.max(0, dragDepth.current - 1);
      if (dragDepth.current === 0) setDragging(false);
    };
    const onDrop = (event: DragEvent) => {
      if (!hasFiles(event)) return;
      event.preventDefault();
      dragDepth.current = 0;
      setDragging(false);
      if (viewRef.current.kind === "working" || !event.dataTransfer) return;
      // Entries can only be taken during the event itself.
      const items = takeDropItems(event.dataTransfer);
      if (items.length === 0) return;
      const gen = ++generation.current;
      window.scrollTo({ top: 0 });
      setView({ kind: "working", phase: "collecting", done: 0, total: 0 });
      announce(phaseLabel("collecting", langRef.current));
      fromDropItems(items, (count) => {
        if (gen === generation.current) setView({ kind: "working", phase: "collecting", done: count, total: 0 });
      })
        .then((collected) => scanCollected(collected, gen))
        .catch(() => {
          if (gen === generation.current) setView({ kind: "error", code: "failed" });
        });
    };
    window.addEventListener("dragenter", onDragEnter);
    window.addEventListener("dragover", onDragOver);
    window.addEventListener("dragleave", onDragLeave);
    window.addEventListener("drop", onDrop);
    return () => {
      window.removeEventListener("dragenter", onDragEnter);
      window.removeEventListener("dragover", onDragOver);
      window.removeEventListener("dragleave", onDragLeave);
      window.removeEventListener("drop", onDrop);
    };
  }, [scanCollected]);

  // Move focus where the person's attention should go after the view changes.
  useEffect(() => {
    if (view.kind === "done") {
      // Results moves focus to its title itself (it may mount a moment later).
      lastReport.current = view;
      if (onReportEntry()) window.history.replaceState({ view: REPORT_STATE }, "");
      else window.history.pushState({ view: REPORT_STATE }, "");
      const { result, notes } = view;
      const summary = summarySentence(countBySeverity(result), result.stats.filesScanned, result.rules.length, langRef.current, gapsOf(result, notes));
      announce(fill(tr(APP.status.done, langRef.current), { summary }));
    } else if (view.kind === "idle" && focusAfterReset.current) {
      focusAfterReset.current = false;
      window.scrollTo({ top: 0 });
      dropZone.current?.focus();
    }
  }, [view]);

  useEffect(() => () => scanHandle.current?.cancel(), []);

  const errorBox =
    view.kind === "error" ? (
      <div className="alert" role="alert">
        <AlertIcon />
        <div>
          <p className="alert-title">{tr(APP.errors.title, lang)}</p>
          <p>
            {fill(tr(APP.errors[view.code], lang), {
              size: megabytes(Number(view.detail ?? 0)),
              max: megabytes(MAX_ZIP_BYTES),
            })}
          </p>
        </div>
      </div>
    ) : null;

  return (
    <>
      <a className="skip-link" href="#main">
        {tr(APP.skipLink, lang)}
      </a>
      <Header lang={lang} onLang={changeLang} onHome={reset} />
      <main id="main" tabIndex={-1}>
        {view.kind === "done" ? (
          <Suspense fallback={<div className="results-loading" />}>
            <Results
              lang={lang}
              result={view.result}
              notes={view.notes}
              source={view.source}
              downloads={(projectName) => (
                <Suspense fallback={null}>
                  <Downloads result={view.result} notes={view.notes} lang={lang} name={view.source.name} projectName={projectName} />
                </Suspense>
              )}
              onReset={reset}
            />
          </Suspense>
        ) : (
          <>
            <Hero
              lang={lang}
              dropZone={
                <DropZone
                  ref={dropZone}
                  lang={lang}
                  dragging={dragging}
                  error={errorBox}
                  onFiles={onFiles}
                  onSample={onSample}
                  busy={
                    view.kind === "working" ? (
                      <ScanStatus lang={lang} phase={view.phase} done={view.done} total={view.total} onCancel={cancel} />
                    ) : null
                  }
                />
              }
            />
            <HowItWorks lang={lang} />
            <Checks lang={lang} />
          </>
        )}
        <Tools lang={lang} />
      </main>
      <Footer lang={lang} />
      <div className="visually-hidden" role="status" aria-live="polite" aria-atomic="true">
        {announcement}
      </div>
      {dragging && view.kind === "done" ? (
        <div className="drop-overlay" aria-hidden="true">
          <p>{tr(APP.drop.active, lang)}</p>
        </div>
      ) : null}
    </>
  );
}
