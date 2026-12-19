import type { Lang } from "@shipbelt/core";
import { APP, LINKS, tr } from "../i18n";
import { LogoMark } from "./Logo";

const LANGS: Lang[] = ["en", "pl"];

interface HeaderProps {
  lang: Lang;
  onLang(lang: Lang): void;
  onHome(): void;
}

export function Header({ lang, onLang, onHome }: HeaderProps) {
  return (
    <header className="site-header">
      <div className="container header-inner">
        <a
          className="brand"
          href="./"
          aria-label={tr(APP.homeLabel, lang)}
          onClick={(event) => {
            if (event.metaKey || event.ctrlKey || event.shiftKey || event.button !== 0) return;
            event.preventDefault();
            onHome();
          }}
        >
          <LogoMark />
          <span className="brand-name">shipbelt</span>
        </a>
        <div className="header-nav">
          <a className="header-link" href={LINKS.github} rel="noopener noreferrer" target="_blank">
            GitHub
          </a>
          <div className="lang-toggle" role="group" aria-label={tr(APP.language, lang)}>
            {LANGS.map((code) => (
              <button
                key={code}
                type="button"
                lang={code}
                className="lang-option"
                aria-pressed={code === lang}
                title={tr(APP.languageNames[code], lang)}
                onClick={() => onLang(code)}
              >
                {code.toUpperCase()}
              </button>
            ))}
          </div>
        </div>
      </div>
    </header>
  );
}
