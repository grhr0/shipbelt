import { VERSION, type Lang } from "@shipbelt/core";
import { APP, LINKS, tr } from "../i18n";
import { LogoMark } from "./Logo";

export function Footer({ lang }: { lang: Lang }) {
  const external = { rel: "noopener noreferrer", target: "_blank" } as const;
  return (
    <footer className="site-footer">
      <div className="container footer-inner">
        <div className="footer-brand">
          <LogoMark />
          <div>
            <p className="footer-name">
              shipbelt <span className="footer-version">v{VERSION}</span>
            </p>
            <p className="footer-disclaimer">{tr(APP.footer.disclaimer, lang)}</p>
          </div>
        </div>
        <ul className="footer-links">
          <li>
            <a href={LINKS.github} {...external}>
              {tr(APP.footer.github, lang)}
            </a>
          </li>
          <li>
            <a href={LINKS.npm} {...external}>
              {tr(APP.footer.npm, lang)}
            </a>
          </li>
          <li>
            <a href={LINKS.license} {...external}>
              {tr(APP.footer.license, lang)}
            </a>
          </li>
          <li>
            <a href={LINKS.author} {...external}>
              {tr(APP.footer.madeBy, lang)}
            </a>
          </li>
        </ul>
      </div>
      <div className="container footer-bottom">
        <p>{tr(APP.footer.noTracking, lang)}</p>
      </div>
    </footer>
  );
}
