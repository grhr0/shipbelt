import { useRef, useState, type KeyboardEvent } from "react";
import { sanitize, UI, type Lang, type ResolvedFinding } from "@shipbelt/core";
import { APP, tr } from "../i18n";
import { CopyButton } from "./CopyButton";

const TABS = [
  { key: "generic", label: UI.promptGeneric },
  { key: "builder", label: UI.promptBuilder },
  { key: "agent", label: UI.promptAgent },
] as const;

type TabKey = (typeof TABS)[number]["key"];

/** The three ready-made prompts of a finding, as an accessible tab list with a copy button. */
export function PromptTabs({ prompts, lang, idPrefix }: { prompts: ResolvedFinding["prompts"]; lang: Lang; idPrefix: string }) {
  const [active, setActive] = useState<TabKey>("generic");
  const tabs = useRef<(HTMLButtonElement | null)[]>([]);

  const onKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let next = -1;
    if (event.key === "ArrowRight") next = (index + 1) % TABS.length;
    else if (event.key === "ArrowLeft") next = (index - 1 + TABS.length) % TABS.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = TABS.length - 1;
    if (next < 0) return;
    event.preventDefault();
    setActive(TABS[next]!.key);
    tabs.current[next]?.focus();
  };

  // Prompts quote file names and code from the project: shown and copied without control
  // or direction-changing characters, so what is pasted is what was read.
  const text = sanitize(prompts[active], true);
  const titleId = `${idPrefix}-prompt-title`;
  return (
    <div className="prompts">
      <div className="prompts-head">
        <h4 className="finding-section-title" id={titleId}>
          {tr(UI.promptTitle, lang)}
        </h4>
        <p className="prompts-hint">{tr(APP.results.promptHint, lang)}</p>
      </div>
      <div className="tabs" role="tablist" aria-labelledby={titleId}>
        {TABS.map((tab, i) => (
          <button
            key={tab.key}
            ref={(node) => {
              tabs.current[i] = node;
            }}
            type="button"
            role="tab"
            id={`${idPrefix}-tab-${tab.key}`}
            className="tab"
            aria-selected={active === tab.key}
            aria-controls={`${idPrefix}-panel`}
            tabIndex={active === tab.key ? 0 : -1}
            onClick={() => setActive(tab.key)}
            onKeyDown={(event) => onKeyDown(event, i)}
          >
            {tr(tab.label, lang)}
          </button>
        ))}
      </div>
      <div className="tab-panel" role="tabpanel" id={`${idPrefix}-panel`} aria-labelledby={`${idPrefix}-tab-${active}`}>
        <p className="prompt-text" id={`${idPrefix}-prompt`} tabIndex={0}>
          {text}
        </p>
        <div className="prompt-actions">
          <CopyButton text={text} lang={lang} describedBy={`${idPrefix}-tab-${active}`} />
        </div>
      </div>
    </div>
  );
}
