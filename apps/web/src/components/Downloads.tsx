import type { Lang, ScanResult } from "@shipbelt/core";
import { APP, tr } from "../i18n";
import type { ScanNotes } from "../lib/protocol";
import { reportText, type ReportFormat } from "../lib/reports";
import { DownloadIcon } from "./Icons";

const FORMATS: readonly { key: ReportFormat; label: string; type: string }[] = [
  { key: "md", label: "Markdown", type: "text/markdown" },
  { key: "html", label: "HTML", type: "text/html" },
  { key: "json", label: "JSON", type: "application/json" },
];

function fileStem(name: string): string {
  const safe = name
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^[-.]+|[-.]+$/g, "")
    .slice(0, 60);
  return safe ? `shipbelt-${safe}` : "shipbelt-report";
}

/**
 * "Download the report" buttons. Each file is built in this tab from the scan result:
 * nothing is sent anywhere. `name` names the file; `projectName` is the name shown on the
 * page (e.g. "tasknest (demo)") and `notes` what wasn't read, so the report says the same
 * as the screen.
 */
export function Downloads({ result, notes, lang, name, projectName }: { result: ScanResult; notes: ScanNotes; lang: Lang; name: string; projectName: string }) {
  const download = (format: (typeof FORMATS)[number]) => {
    const blob = new Blob([reportText(format.key, result, notes, lang, projectName)], { type: `${format.type};charset=utf-8` });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `${fileStem(name)}.${format.key}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
  };

  return (
    <div className="downloads">
      <p className="downloads-title" id="downloads-title">
        {tr(APP.results.downloads, lang)}
      </p>
      <div className="downloads-buttons" role="group" aria-labelledby="downloads-title">
        {FORMATS.map((format) => (
          <button key={format.key} type="button" className="button button-secondary button-small" onClick={() => download(format)}>
            <DownloadIcon />
            <span>{format.label}</span>
          </button>
        ))}
      </div>
      <p className="downloads-hint">{tr(APP.results.downloadsHint, lang)}</p>
    </div>
  );
}
