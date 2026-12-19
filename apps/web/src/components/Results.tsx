import { useEffect, useMemo, useRef, type ReactNode } from "react";
import {
  countBySeverity,
  failedCheckLine,
  fill,
  groupFindings,
  MANUAL_CHECKS,
  resolveFinding,
  ruleById,
  sanitize,
  summarySentence,
  UI,
  type FileKind,
  type Lang,
  type ResolvedFinding,
  type ScanResult,
} from "@shipbelt/core";
import { APP, tr } from "../i18n";
import { formatNumber, megabytes, plural } from "../lib/format";
import { MAX_FILE_BYTES, MAX_FILES, MAX_TOTAL_BYTES } from "../lib/limits";
import { gapsOf } from "../lib/notes";
import type { ScanNotes } from "../lib/protocol";
import { FindingCard, findingAnchor, INDEX_ID, jumpTo, SeverityBadge } from "./FindingCard";
import { ArrowLeftIcon, ClipboardListIcon, ExternalIcon, InfoIcon, ShieldCheckIcon } from "./Icons";
import { RichText } from "./RichText";

export type ScanSource = { type: "sample"; name: string } | { type: "project"; name: string };

interface ResultsProps {
  lang: Lang;
  result: ScanResult;
  notes: ScanNotes;
  source: ScanSource;
  /** "Download the report" buttons for the project name shown on the page. */
  downloads?: (projectName: string) => ReactNode;
  onReset(): void;
}

const KIND_ORDER: FileKind[] = ["client", "build", "server", "env", "unknown"];

function noteLines(result: ScanResult, notes: ScanNotes, lang: Lang): string[] {
  const lines = (result.errors ?? []).map((error) => failedCheckLine(error, lang));
  const max = formatNumber(MAX_FILES, lang);
  if (notes.truncated) lines.push(fill(tr(APP.results.truncated, lang), { max }));
  if (notes.tooLarge > 0) lines.push(plural(APP.results.tooLarge[lang], notes.tooLarge, lang, { mb: megabytes(MAX_FILE_BYTES) }));
  if (notes.capped) lines.push(fill(tr(APP.results.capped, lang), { mb: megabytes(MAX_TOTAL_BYTES) }));
  if (notes.zipSkipped > 0) lines.push(plural(APP.results.zipSkipped[lang], notes.zipSkipped, lang));
  if (notes.unreadable > 0) lines.push(plural(APP.results.unreadable[lang], notes.unreadable, lang));
  return lines;
}

/** The report: summary, findings, things to check by hand. */
export function Results({ lang, result, notes, source, downloads, onReset }: ResultsProps) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  // A new report: start at the top, with keyboard and screen reader focus on its title.
  useEffect(() => {
    window.scrollTo({ top: 0 });
    headingRef.current?.focus({ preventScroll: true });
  }, [result]);

  // Findings that need the same fix share one card, which lists the other places.
  const groups = useMemo(
    () =>
      groupFindings(
        result.findings.flatMap((finding): ResolvedFinding[] => {
          const rule = ruleById(finding.ruleId);
          return rule ? [resolveFinding(rule, finding, lang)] : [];
        }),
        lang,
      ),
    [result, lang],
  );
  const counts = countBySeverity(result);
  const { critical, warning } = counts;
  const files = result.stats.filesScanned;
  const kinds = KIND_ORDER.filter((kind) => result.stats.kinds[kind] > 0);
  const notesList = noteLines(result, notes, lang);
  const projectName =
    source.type === "sample"
      ? fill(tr(APP.results.sampleName, lang), { name: source.name })
      : sanitize(source.name) || tr(APP.results.unnamed, lang);
  // The same sentence as the CLI and the reports, with correct plural forms.
  const summary = summarySentence(counts, files, result.rules.length, lang, gapsOf(result, notes));

  return (
    <section className="results" aria-labelledby="results-title">
      <div className="container">
        <div className="results-top">
          <button type="button" className="button button-ghost button-small back-button" onClick={onReset}>
            <ArrowLeftIcon />
            <span>{tr(APP.results.scanAnother, lang)}</span>
          </button>
        </div>

        <header className="results-head">
          <p className="eyebrow">
            <span className="eyebrow-name">{tr(APP.results.project, lang)}</span>
            <span className="eyebrow-sep" aria-hidden="true" />
            <span className="results-project">{projectName}</span>
          </p>
          <h1 className="results-title" id="results-title" ref={headingRef} tabIndex={-1}>
            {tr(UI.reportTitle, lang)}
          </h1>
        </header>

        <div className={`summary${result.findings.length === 0 ? " summary-clean" : ""}`}>
          <dl className="stats">
            <div className={`stat stat-critical${critical > 0 ? " is-active" : ""}`}>
              <dt>{tr(APP.results.critical, lang)}</dt>
              <dd>{formatNumber(critical, lang)}</dd>
            </div>
            <div className={`stat stat-warning${warning > 0 ? " is-active" : ""}`}>
              <dt>{tr(APP.results.warnings, lang)}</dt>
              <dd>{formatNumber(warning, lang)}</dd>
            </div>
            <div className="stat stat-files">
              <dt>{tr(APP.results.files, lang)}</dt>
              <dd>{formatNumber(files, lang)}</dd>
            </div>
          </dl>
          <div className="summary-body">
            {groups.length > 0 ? (
              <p className="summary-text" data-testid="summary">
                {summary}
              </p>
            ) : null}
            {kinds.length > 0 ? (
              <p className="summary-kinds">
                <span className="summary-kinds-label">{tr(UI.scannedKinds, lang)}:</span>{" "}
                {kinds.map((kind, i) => (
                  <span key={kind} className="kind-chip">
                    {/* The kind labels have no plural forms, so the count follows the label. */}
                    {tr(UI.kind[kind], lang)}: <strong>{formatNumber(result.stats.kinds[kind], lang)}</strong>
                    {i < kinds.length - 1 ? <span className="visually-hidden">, </span> : null}
                  </span>
                ))}
                <span className="kind-chip kind-chip-muted">{plural(APP.results.checksRun[lang], result.rules.length, lang)}</span>
              </p>
            ) : null}
            {!result.hadGitInfo ? (
              <p className="summary-note">
                <InfoIcon />
                <span>{tr(UI.noGitInfo, lang)}</span>
              </p>
            ) : null}
            {notesList.length > 0 ? (
              <div className="summary-note summary-note-warn" role="note">
                <InfoIcon />
                <div>
                  <p className="summary-note-title">{tr(APP.results.notesTitle, lang)}</p>
                  <ul>
                    {notesList.map((line) => (
                      <li key={line}>{line}</li>
                    ))}
                  </ul>
                </div>
              </div>
            ) : null}
            {downloads?.(projectName)}
          </div>
        </div>

        {groups.length > 0 ? (
          <>
            <nav className="finding-index" aria-labelledby={INDEX_ID}>
              <h2 className="section-title section-title-small" id={INDEX_ID} tabIndex={-1}>
                {tr(APP.results.toFix, lang)} <span className="count">{formatNumber(result.findings.length, lang)}</span>
              </h2>
              {critical > 0 ? <p className="finding-index-hint">{tr(APP.results.criticalHint, lang)}</p> : null}
              {critical === 0 && warning > 0 ? <p className="finding-index-hint">{tr(APP.results.warningHint, lang)}</p> : null}
              <ol className="finding-index-list">
                {groups.map((group, i) => (
                  <li key={findingAnchor(i)}>
                    <a href={`#${findingAnchor(i)}`} onClick={(event) => jumpTo(event, findingAnchor(i))}>
                      <SeverityBadge severity={group.first.finding.severity} lang={lang} />
                      <span className="finding-index-title">
                        {sanitize(group.first.title)}
                        {group.more.length ? (
                          <>
                            <span className="finding-index-more" aria-hidden="true">
                              +{formatNumber(group.more.length, lang)}
                            </span>
                            <span className="visually-hidden">, {group.moreLabel}</span>
                          </>
                        ) : null}
                      </span>
                      <code className="finding-index-file">{sanitize(`${group.first.finding.file}:${group.first.finding.line}`)}</code>
                    </a>
                  </li>
                ))}
              </ol>
            </nav>
            <div className="findings">
              {groups.map((group, i) => (
                <FindingCard key={findingAnchor(i)} group={group} index={i} lang={lang} />
              ))}
            </div>
          </>
        ) : (
          <div className="clean-state">
            <div className="clean-icon" aria-hidden="true">
              <ShieldCheckIcon />
            </div>
            <h2 className="clean-title">{tr(APP.results.cleanTitle, lang)}</h2>
            <p data-testid="summary">{summary}</p>
          </div>
        )}

        <ManualChecks lang={lang} />
      </div>
    </section>
  );
}

export function ManualChecks({ lang }: { lang: Lang }): ReactNode {
  return (
    <section className="manual" aria-labelledby="manual-title">
      <div className="manual-head">
        <div className="manual-icon" aria-hidden="true">
          <ClipboardListIcon />
        </div>
        <div>
          <h2 className="section-title section-title-small" id="manual-title">
            {tr(UI.manualTitle, lang)}
          </h2>
          <p className="section-lead">{tr(UI.manualIntro, lang)}</p>
        </div>
      </div>
      <ol className="manual-list">
        {MANUAL_CHECKS.map((check) => (
          <li key={check.id} className="manual-item">
            <h3 className="manual-item-title">{tr(check.title, lang)}</h3>
            <p>
              <RichText text={tr(check.body, lang)} />
            </p>
            {check.sources?.length ? (
              <p className="manual-source">
                {tr(UI.source, lang)}:{" "}
                {check.sources.map((ref, i) => (
                  <span key={ref.url}>
                    {i > 0 ? " · " : null}
                    <a href={ref.url} rel="noopener noreferrer" target="_blank">
                      {ref.label}
                      <ExternalIcon className="icon-inline" />
                    </a>
                  </span>
                ))}
              </p>
            ) : null}
          </li>
        ))}
      </ol>
    </section>
  );
}
