import type { ReactNode } from "react";
import { UI, type Lang } from "@shipbelt/core";
import { APP, tr } from "../i18n";
import { LockIcon } from "./Icons";

interface HeroProps {
  lang: Lang;
  /** The drop zone (owned by App, which also handles drops on the whole page). */
  dropZone: ReactNode;
}

export function Hero({ lang, dropZone }: HeroProps) {
  return (
    <section className="hero" aria-labelledby="hero-title">
      <div className="container hero-grid">
        <div className="hero-copy">
          <p className="eyebrow">
            <span className="eyebrow-name">shipbelt</span>
            <span className="eyebrow-sep" aria-hidden="true" />
            <span>{tr(APP.hero.eyebrow, lang)}</span>
          </p>
          <h1 className="hero-title" id="hero-title">
            {tr(UI.tagline, lang)}
          </h1>
          <p className="hero-lead">{tr(APP.hero.lead, lang)}</p>
          <p className="hero-tools">{tr(APP.hero.tools, lang)}</p>
        </div>
        <div className="hero-action">
          {/* The belt: a diagonal strap behind the drop zone, like the logo. */}
          <div className="hero-strap" aria-hidden="true" />
          {dropZone}
        </div>
        <div className="privacy">
          <div className="privacy-icon" aria-hidden="true">
            <LockIcon />
          </div>
          <div>
            <p className="privacy-title">{tr(APP.privacy.title, lang)}</p>
            <p className="privacy-body">
              {tr(UI.privacy, lang)} {tr(APP.privacy.proof, lang)}
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
