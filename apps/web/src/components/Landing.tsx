import type { Lang } from "@shipbelt/core";
import { ACTION_FILE, actionSnippet, APP, CLI_COMMANDS, tr } from "../i18n";
import { CopyButton } from "./CopyButton";
import { ShieldCheckIcon, TerminalIcon, WorkflowIcon } from "./Icons";

/** The checks, in the engine's report order (ids match @shipbelt/core's RULES). */
const CHECK_IDS = Object.keys(APP.checks.items);

export function HowItWorks({ lang }: { lang: Lang }) {
  return (
    <section className="section how" aria-labelledby="how-title">
      <div className="container">
        <h2 className="section-title" id="how-title">
          {tr(APP.how.title, lang)}
        </h2>
        <ol className="how-steps">
          {APP.how.steps.map((step, i) => (
            <li className="how-step" key={i}>
              <span className="how-number" aria-hidden="true">
                {i + 1}
              </span>
              <h3 className="how-step-title">{tr(step.title, lang)}</h3>
              <p>{tr(step.body, lang)}</p>
            </li>
          ))}
        </ol>
      </div>
    </section>
  );
}

export function Checks({ lang }: { lang: Lang }) {
  return (
    <section className="section checks" aria-labelledby="checks-title">
      <div className="container checks-grid">
        <div className="checks-intro">
          <h2 className="section-title" id="checks-title">
            {tr(APP.checks.title, lang)}
          </h2>
          <p className="section-lead">{tr(APP.checks.intro, lang)}</p>
        </div>
        <ul className="checks-list">
          {CHECK_IDS.map((id) => (
            <li key={id} className="check-item">
              <ShieldCheckIcon className="check-icon" />
              <div>
                <p className="check-text">{tr(APP.checks.items[id]!, lang)}</p>
                <code className="check-id">{id}</code>
              </div>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}

export function Tools({ lang }: { lang: Lang }) {
  return (
    <section className="section tools" aria-labelledby="tools-title">
      <div className="container">
        <h2 className="section-title" id="tools-title">
          {tr(APP.tools.title, lang)}
        </h2>
        <div className="tools-grid">
          <div className="tool-card">
            <div className="tool-card-head">
              <TerminalIcon />
              <h3 className="tool-card-title">CLI</h3>
            </div>
            <p>{tr(APP.tools.cliBody, lang)}</p>
            <div className="commands">
              {CLI_COMMANDS.map((command, i) => (
                <div className="command" key={command}>
                  <pre className="command-text" id={`cli-command-${i}`}>
                    <code>
                      <span className="command-prompt" aria-hidden="true">
                        ${" "}
                      </span>
                      {command}
                    </code>
                  </pre>
                  <CopyButton text={command} lang={lang} label={tr(APP.tools.copyCommand, lang)} describedBy={`cli-command-${i}`} />
                </div>
              ))}
            </div>
          </div>
          <div className="tool-card">
            <div className="tool-card-head">
              <WorkflowIcon />
              <h3 className="tool-card-title">GitHub Action</h3>
            </div>
            <p>{tr(APP.tools.actionBody, lang)}</p>
            <div className="code-window">
              <div className="code-window-bar">
                <code className="code-window-file">{ACTION_FILE}</code>
                <CopyButton text={actionSnippet(lang)} lang={lang} label={tr(APP.tools.copySnippet, lang)} />
              </div>
              <pre className="code-window-body" tabIndex={0}>
                <code>{actionSnippet(lang)}</code>
              </pre>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
