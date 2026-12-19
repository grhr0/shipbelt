import { useEffect, useRef, useState } from "react";
import { UI, type Lang } from "@shipbelt/core";
import { APP, tr } from "../i18n";
import { copyText } from "../lib/clipboard";
import { CheckIcon, CopyIcon } from "./Icons";

interface CopyButtonProps {
  text: string;
  lang: Lang;
  /** Visible label; defaults to "Copy". */
  label?: string;
  /** Extra words for screen readers, e.g. which prompt is copied. */
  describedBy?: string;
  className?: string;
}

type State = "idle" | "copied" | "failed";

/** A copy button that says "Copied" for a moment, and tells screen readers too. */
export function CopyButton({ text, lang, label, describedBy, className }: CopyButtonProps) {
  const [state, setState] = useState<State>("idle");
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);

  const onClick = async () => {
    const ok = await copyText(text);
    setState(ok ? "copied" : "failed");
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setState("idle"), 2200);
  };

  const idleLabel = label ?? tr(UI.copy, lang);
  return (
    <>
      <button
        type="button"
        className={`button button-small copy-button${state === "copied" ? " is-copied" : ""}${className ? ` ${className}` : ""}`}
        onClick={onClick}
        aria-describedby={describedBy}
      >
        {state === "copied" ? <CheckIcon /> : <CopyIcon />}
        <span>{state === "copied" ? tr(UI.copied, lang) : idleLabel}</span>
      </button>
      <span className="visually-hidden" role="status" aria-live="polite">
        {state === "copied" ? tr(UI.copied, lang) : state === "failed" ? tr(APP.results.copyFailed, lang) : ""}
      </span>
    </>
  );
}
