import { fill, type Lang } from "@shipbelt/core";
import { APP, tr } from "../i18n";
import { formatNumber, plural } from "../lib/format";
import type { Phase } from "../lib/protocol";
import { LockIcon } from "./Icons";

/** What the app is doing right now. "collecting" walks a dropped folder on the main thread. */
export type WorkPhase = "collecting" | "sample" | Phase;

interface ScanStatusProps {
  lang: Lang;
  phase: WorkPhase;
  done: number;
  total: number;
  onCancel(): void;
}

export function phaseLabel(phase: WorkPhase, lang: Lang): string {
  return tr(APP.status[phase], lang);
}

/** The progress card shown while a scan runs. Screen readers get the phase from the page's live region. */
export function ScanStatus({ lang, phase, done, total, onCancel }: ScanStatusProps) {
  const determinate = (phase === "reading" || phase === "unzipping") && total > 0;
  let detail = "";
  if (phase === "collecting" && done > 0) detail = plural(APP.status.found[lang], done, lang);
  else if (determinate) {
    detail = fill(tr(APP.status.progress, lang), { done: formatNumber(done, lang), total: formatNumber(total, lang) });
  }
  return (
    <div className="scan-status">
      <div className="scan-status-head">
        <span className="spinner" aria-hidden="true" />
        <p className="scan-status-phase">{phaseLabel(phase, lang)}</p>
        <p className="scan-status-detail" aria-hidden={detail ? undefined : true}>
          {detail}
        </p>
      </div>
      {determinate ? (
        <progress className="progress" max={total} value={done} aria-label={phaseLabel(phase, lang)} />
      ) : (
        <progress className="progress" aria-label={phaseLabel(phase, lang)} />
      )}
      <div className="scan-status-foot">
        <p className="scan-status-local">
          <LockIcon />
          <span>{tr(APP.status.local, lang)}</span>
        </p>
        <button type="button" className="button button-ghost button-small" onClick={onCancel}>
          {tr(APP.status.cancel, lang)}
        </button>
      </div>
    </div>
  );
}
