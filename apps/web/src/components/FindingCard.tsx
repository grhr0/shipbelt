import type { MouseEvent } from "react";
import { sanitize, UI, type FindingGroup, type Lang } from "@shipbelt/core";
import { APP, tr } from "../i18n";
import { AlertIcon, ExternalIcon, InfoIcon, KeyIcon } from "./Icons";
import { PromptTabs } from "./PromptTabs";
import { RichText } from "./RichText";

export function SeverityBadge({ severity, lang }: { severity: "critical" | "warning"; lang: Lang }) {
  return (
    <span className={`badge badge-${severity}`}>
      {severity === "critical" ? <AlertIcon /> : <InfoIcon />}
      {tr(UI.severity[severity], lang)}
    </span>
  );
}

export function findingAnchor(index: number): string {
  return `finding-${index + 1}`;
}

/** The heading of the "To fix" list, which every card links back to. */
export const INDEX_ID = "finding-index-title";

/**
 * Scroll to a card or the list and move keyboard focus there. The default jump is
 * prevented so the address keeps no #fragment: the report's own history entry is what
 * the browser's Back button returns from.
 */
export function jumpTo(event: MouseEvent<HTMLAnchorElement>, id: string): void {
  event.preventDefault();
  const target = document.getElementById(id);
  target?.scrollIntoView({ block: "start" });
  target?.focus({ preventScroll: true });
}

/**
 * One problem, with every text resolved in the current language by @shipbelt/core. The
 * first place is explained in full; other places with the same fix are compact rows.
 * File names and code come from the scanned project, so they are cleaned of control and
 * direction-changing characters that could make the page show something else.
 */
export function FindingCard({ group, index, lang }: { group: FindingGroup; index: number; lang: Lang }) {
  const resolved = group.first;
  const { finding, rule } = resolved;
  const id = findingAnchor(index);
  const location = sanitize(`${finding.file}:${finding.line}`);
  return (
    <article
      className={`finding finding-${finding.severity}`}
      id={id}
      aria-labelledby={`${id}-title`}
      data-rule={finding.ruleId}
      tabIndex={-1}
    >
      <header className="finding-head">
        <div className="finding-meta">
          <SeverityBadge severity={finding.severity} lang={lang} />
          <code className="finding-rule">{rule.id}</code>
        </div>
        <h3 className="finding-title" id={`${id}-title`}>
          {sanitize(resolved.title)}
        </h3>
        <p className="finding-location">
          <span className="visually-hidden">{tr(UI.location, lang)}: </span>
          <code>{location}</code>
        </p>
      </header>

      {finding.excerpt ? (
        <figure className="excerpt">
          <figcaption className="excerpt-caption">
            <span>
              {tr(APP.results.code, lang)} · {tr(UI.line, lang)} {finding.line}
            </span>
            {finding.secret ? <span className="excerpt-masked">{tr(APP.results.masked, lang)}</span> : null}
          </figcaption>
          <pre className="excerpt-code" tabIndex={0}>
            <code>{sanitize(finding.excerpt, true)}</code>
          </pre>
        </figure>
      ) : null}

      <div className="finding-body">
        <section className="finding-section">
          <h4 className="finding-section-title">{tr(UI.whatItMeans, lang)}</h4>
          <p>
            <RichText text={resolved.what} />
          </p>
        </section>
        <section className="finding-section">
          <h4 className="finding-section-title">{tr(UI.whatCouldHappen, lang)}</h4>
          <p>
            <RichText text={resolved.impact} />
          </p>
        </section>
      </div>

      <section className="finding-section">
        <h4 className="finding-section-title">{tr(UI.howToFix, lang)}</h4>
        <ol className="fix-steps">
          {resolved.fix.map((step, i) => (
            <li key={i}>
              <RichText text={step} />
            </li>
          ))}
        </ol>
      </section>

      {resolved.rotate ? (
        <div className="callout callout-key">
          <div className="callout-icon" aria-hidden="true">
            <KeyIcon />
          </div>
          <div>
            <h4 className="callout-title">
              {tr(UI.rotateTitle, lang)}
            </h4>
            <p>
              <RichText text={resolved.rotate} />
            </p>
          </div>
        </div>
      ) : null}

      {group.more.length ? <MorePlaces group={group} /> : null}

      <PromptTabs prompts={group.prompts} lang={lang} idPrefix={id} />

      {rule.references.length > 0 ? (
        <footer className="finding-refs">
          <h4 className="finding-refs-title">{tr(UI.learnMore, lang)}</h4>
          <ul>
            {rule.references.map((ref) => (
              <li key={ref.url}>
                <a href={ref.url} rel="noopener noreferrer" target="_blank">
                  {ref.label}
                  <ExternalIcon className="icon-inline" />
                </a>
              </li>
            ))}
          </ul>
        </footer>
      ) : null}

      <p className="finding-back">
        <a href={`#${INDEX_ID}`} onClick={(event) => jumpTo(event, INDEX_ID)}>
          {tr(APP.results.backToList, lang)}
        </a>
      </p>
    </article>
  );
}

/** The other places with the same problem: where, and the line of code when there is one. */
function MorePlaces({ group }: { group: FindingGroup }) {
  return (
    <div className="more-places">
      <h4 className="finding-section-title">{group.moreLabel}</h4>
      <ul className="more-places-list">
        {group.more.map((item, i) => (
          <li key={i}>
            <code className="more-places-file">{sanitize(`${item.finding.file}:${item.finding.line}`)}</code>
            {item.title !== group.first.title ? <span className="more-places-title">{sanitize(item.title)}</span> : null}
            {item.finding.excerpt ? (
              <pre className="more-places-code" tabIndex={0}>
                <code>{sanitize(item.finding.excerpt)}</code>
              </pre>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  );
}
