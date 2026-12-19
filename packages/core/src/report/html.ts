import { MANUAL_CHECKS, UI } from "../i18n.js";
import { VERSION } from "../version.js";
import type { Lang, Reference, ScanResult } from "../types.js";
import { groupFindings, type FindingGroup } from "./group.js";
import { notCheckedLines, resolveAll } from "./rule-texts.js";
import { gapsOf, hasGaps, R, scanErrors, scannedPhrase, severityLabel, summarySentence, tr } from "./strings.js";
import { countBySeverity, escapeHtml, isWebUrl, type UnreadFile } from "./util.js";

export interface HtmlOptions {
  lang: Lang;
  /** Shown in the title, e.g. the scanned folder's name. */
  projectName?: string;
  /** Files the caller couldn't read: named in the report and in the summary. */
  unread?: UnreadFile[];
  /** The caller stopped reading the project early (a file-count or size limit): said in the report and in the summary. */
  truncated?: boolean;
}

const esc = escapeHtml;

/** Escape text; text between backticks (used in rule and manual-check texts) becomes `<code>`. */
function rich(text: string): string {
  return text
    .split(/(`[^`]+`)/)
    .map((part, i) => (i % 2 === 1 ? `<code>${esc(part.slice(1, -1))}</code>` : esc(part)))
    .join("");
}

/**
 * The only script in the report: prompt tabs and copy buttons. It is static (localized
 * labels come from data attributes), so the Content-Security-Policy can allow exactly
 * this script by its hash and nothing else. If you change it, update SCRIPT_HASH
 * (the test in report.test.ts prints the new value).
 */
export const SCRIPT = `document.documentElement.classList.add("js");
var live = document.getElementById("live");
document.querySelectorAll("[role=tablist]").forEach(function (list) {
  var tabs = Array.prototype.slice.call(list.querySelectorAll("[role=tab]"));
  function select(tab, focus) {
    tabs.forEach(function (t) {
      var on = t === tab;
      t.setAttribute("aria-selected", on ? "true" : "false");
      t.tabIndex = on ? 0 : -1;
      document.getElementById(t.getAttribute("aria-controls")).hidden = !on;
    });
    if (focus) tab.focus();
  }
  tabs.forEach(function (tab, i) {
    tab.addEventListener("click", function () { select(tab, false); });
    tab.addEventListener("keydown", function (e) {
      var next = e.key === "ArrowRight" ? i + 1 : e.key === "ArrowLeft" ? i - 1 : e.key === "Home" ? 0 : e.key === "End" ? tabs.length - 1 : null;
      if (next === null) return;
      e.preventDefault();
      select(tabs[(next + tabs.length) % tabs.length], true);
    });
  });
  select(tabs[0], false);
});
document.querySelectorAll("button[data-copy]").forEach(function (button) {
  button.hidden = false;
  button.addEventListener("click", function () {
    var text = document.getElementById(button.getAttribute("data-copy")).textContent;
    function done() {
      var label = button.textContent;
      button.textContent = button.getAttribute("data-copied");
      live.textContent = button.getAttribute("data-copied");
      setTimeout(function () { button.textContent = label; live.textContent = ""; }, 2000);
    }
    function fallback() {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      try { document.execCommand("copy"); done(); } catch (err) {}
      area.remove();
    }
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(done, fallback);
    else fallback();
  });
});`;

/** `sha256-…` of SCRIPT, for the Content-Security-Policy. Checked by a test. */
export const SCRIPT_HASH = "sha256-pJNniGU79LFawThv3GcQy9b4po4UHsLZpG8ew6J2XoQ=";

const CSS = `:root{color-scheme:light dark;--bg:#fbfbfa;--fg:#1c1d1f;--muted:#5d6168;--card:#fff;--line:#dfe1e4;--code:#f2f3f5;--crit:#b3261e;--crit-bg:#fdecea;--warn:#8a5300;--warn-bg:#fff4dc;--ok:#1d6b3a;--ok-bg:#e6f4ea;--accent:#2f55d4}
@media (prefers-color-scheme:dark){:root{--bg:#141517;--fg:#e8e9eb;--muted:#a2a7ae;--card:#1d1f22;--line:#33363b;--code:#26292d;--crit:#ff8a80;--crit-bg:#3a1d1b;--warn:#ffcc66;--warn-bg:#3a2e14;--ok:#7fd69b;--ok-bg:#16301f;--accent:#9db4ff}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:52rem;margin:0 auto;padding:2rem 1.25rem 3rem}
a{color:var(--accent)}
a:focus-visible,button:focus-visible,[tabindex]:focus-visible{outline:3px solid var(--accent);outline-offset:2px}
.skip{position:absolute;left:-999px}.skip:focus{left:1rem;top:1rem;background:var(--card);padding:.5rem}
.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
header{margin-bottom:1.5rem}
.brand{font-weight:700;letter-spacing:.02em;color:var(--muted);margin:0}
h1{font-size:1.75rem;line-height:1.25;margin:.25rem 0 1rem}
h2{font-size:1.3rem;margin:2.5rem 0 .75rem}
h3{font-size:1.15rem;line-height:1.35;margin:0 0 .5rem}
h4{font-size:1rem;margin:1.25rem 0 .35rem}
p{margin:.35rem 0}
p,li{overflow-wrap:anywhere}
.summary{border-radius:12px;padding:1rem 1.25rem;font-weight:600}
.summary.critical{background:var(--crit-bg);color:var(--crit)}
.summary.warning{background:var(--warn-bg);color:var(--warn)}
.summary.ok{background:var(--ok-bg);color:var(--ok)}
.summary p{color:var(--fg);font-weight:400}
.meta,.note{color:var(--muted);font-size:.9rem}
.finding{background:var(--card);border:1px solid var(--line);border-left:6px solid var(--warn);border-radius:12px;padding:1.25rem 1.25rem 1rem;margin:1rem 0;break-inside:avoid-page}
.finding.critical{border-left-color:var(--crit)}
.badge{display:inline-block;font-size:.8rem;font-weight:700;text-transform:uppercase;letter-spacing:.04em;border-radius:999px;padding:.1rem .6rem;margin-bottom:.4rem}
.badge.critical{background:var(--crit-bg);color:var(--crit)}
.badge.warning{background:var(--warn-bg);color:var(--warn)}
.loc{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.9rem;color:var(--muted);overflow-wrap:anywhere}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.88rem}
code{background:var(--code);border-radius:4px;padding:.05rem .3rem;overflow-wrap:anywhere}
pre{background:var(--code);border-radius:8px;padding:.75rem 1rem;margin:.5rem 0;white-space:pre-wrap;overflow-wrap:anywhere}
pre code{background:none;padding:0}
ol,ul{padding-left:1.4rem;margin:.35rem 0}
li{margin:.25rem 0}
.rotate{background:var(--crit-bg);border-radius:8px;padding:.6rem .9rem;margin-top:.75rem}
.rotate h4{margin-top:0;color:var(--crit)}
.prompts{margin-top:1rem}
.tablist{display:none;gap:.25rem;flex-wrap:wrap;border-bottom:1px solid var(--line)}
.js .tablist{display:flex}
.js .panel-label{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
[role=tab]{font:inherit;font-size:.9rem;background:none;color:var(--muted);border:0;border-bottom:3px solid transparent;padding:.4rem .7rem;cursor:pointer}
[role=tab][aria-selected=true]{color:var(--fg);border-bottom-color:var(--accent);font-weight:600}
.panel-label{font-size:.9rem;margin:.75rem 0 0}
.copy{font:inherit;font-size:.85rem;border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:6px;padding:.25rem .75rem;cursor:pointer}
.refs{font-size:.9rem;margin-top:.75rem}
.manual li{margin:.9rem 0}
.manual h3{font-size:1rem;margin:0 0 .15rem}
.more{margin-top:1rem}
.more ul{list-style:none;padding:0}
.more li{border-top:1px solid var(--line);padding:.5rem 0;margin:0}
.more pre{margin:.3rem 0 0;padding:.4rem .6rem}
.index ol{padding-left:1.6rem}
.index .loc{margin-left:.4rem}
.notice{border:1px solid var(--line);border-radius:8px;padding:.6rem .9rem;margin:.75rem 0}
footer{margin-top:3rem;border-top:1px solid var(--line);padding-top:1rem;color:var(--muted);font-size:.9rem}
@media print{body{background:#fff;color:#000;font-size:11pt}.wrap{max-width:none;padding:0}.tablist,.copy,.skip{display:none!important}[role=tabpanel]{display:block!important}.js .panel-label{position:static;width:auto;height:auto;clip:auto}.finding{border-color:#999}a{color:#000}a[href^=http]::after{content:" (" attr(href) ")";font-size:.8em}}`;

function links(refs: Reference[]): string {
  return refs
    .filter((ref) => isWebUrl(ref.url))
    .map((ref) => `<a href="${esc(ref.url)}" rel="noopener noreferrer">${esc(ref.label)}</a>`)
    .join(" · ");
}

function findingHtml(group: FindingGroup, index: number, lang: Lang): string {
  const item = group.first;
  const f = item.finding;
  const id = `f${index + 1}`;
  const parts: string[] = [];
  parts.push(`<article class="finding ${f.severity}" id="${id}" aria-labelledby="${id}-title">`);
  parts.push(`<span class="badge ${f.severity}">${esc(severityLabel(f.severity, lang))}</span>`);
  parts.push(`<h3 id="${id}-title">${esc(item.title)}</h3>`);
  parts.push(`<p class="loc"><span class="sr-only">${esc(UI.location[lang])}: </span>${esc(f.file)}:${f.line}</p>`);
  if (f.excerpt) parts.push(`<pre><code>${esc(f.excerpt)}</code></pre>`);
  if (item.what) parts.push(`<h4>${esc(UI.whatItMeans[lang])}</h4><p>${rich(item.what)}</p>`);
  if (item.impact) parts.push(`<h4>${esc(UI.whatCouldHappen[lang])}</h4><p>${rich(item.impact)}</p>`);
  if (item.fix.length) parts.push(`<h4>${esc(UI.howToFix[lang])}</h4><ol>${item.fix.map((step) => `<li>${rich(step)}</li>`).join("")}</ol>`);
  if (item.rotate) parts.push(`<div class="rotate"><h4>${esc(UI.rotateTitle[lang])}</h4><p>${rich(item.rotate)}</p></div>`);
  if (group.more.length) {
    parts.push(`<div class="more"><h4>${esc(group.moreLabel)}</h4><ul>`);
    for (const other of group.more) {
      const o = other.finding;
      // The title is repeated only when it names something else (another table, another variable).
      const what = other.title !== item.title ? ` ${esc(other.title)}` : "";
      parts.push(`<li><span class="loc">${esc(o.file)}:${o.line}</span>${what}${o.excerpt ? `<pre><code>${esc(o.excerpt)}</code></pre>` : ""}</li>`);
    }
    parts.push(`</ul></div>`);
  }
  if (group.prompts.generic) {
    const tabs = [
      { key: "generic", label: UI.promptGeneric[lang], text: group.prompts.generic },
      { key: "builder", label: UI.promptBuilder[lang], text: group.prompts.builder },
      { key: "agent", label: UI.promptAgent[lang], text: group.prompts.agent },
    ].filter((tab) => tab.text);
    // A plain <div>, not a <section>: one named landmark per finding would flood a screen reader's landmark list.
    parts.push(`<div class="prompts"><h4 id="${id}-prompts">${esc(UI.promptTitle[lang])}</h4>`);
    parts.push(`<div class="tablist" role="tablist" aria-labelledby="${id}-prompts">`);
    for (const tab of tabs) {
      parts.push(`<button type="button" role="tab" id="${id}-${tab.key}-tab" aria-controls="${id}-${tab.key}" aria-selected="false">${esc(tab.label)}</button>`);
    }
    parts.push(`</div>`);
    for (const tab of tabs) {
      parts.push(
        `<div role="tabpanel" id="${id}-${tab.key}" aria-labelledby="${id}-${tab.key}-tab" tabindex="0">` +
          `<p class="panel-label">${esc(tab.label)}</p>` +
          `<pre id="${id}-${tab.key}-text">${esc(tab.text)}</pre>` +
          `<button type="button" class="copy" data-copy="${id}-${tab.key}-text" data-copied="${esc(UI.copied[lang])}" hidden>${esc(UI.copy[lang])}</button>` +
          `</div>`,
      );
    }
    parts.push(`</div>`);
  }
  const refs = links(item.rule.references);
  if (refs) parts.push(`<p class="refs">${esc(UI.learnMore[lang])}: ${refs}</p>`);
  parts.push(`</article>`);
  return parts.join("\n");
}

/** A list of the findings with links, so a long report can be scanned at a glance. */
function indexHtml(groups: FindingGroup[], lang: Lang): string {
  const items = groups.map((group, i) => {
    const f = group.first.finding;
    const more = group.more.length ? ` <span class="meta">(+${group.more.length})</span>` : "";
    return `<li><a href="#f${i + 1}">${esc(group.first.title)}</a><span class="loc">${esc(f.file)}:${f.line}</span>${more}</li>`;
  });
  return `<nav class="index" aria-labelledby="h-index"><h2 id="h-index">${esc(tr(R.findingIndex, lang))}</h2><ol>${items.join("")}</ol></nav>`;
}

/**
 * One self-contained HTML document: inline CSS, light and dark themes, print styles,
 * and a tiny script for prompt tabs and copy buttons (the report works without it).
 * Everything that comes from the scanned project is escaped.
 */
export function renderHtml(result: ScanResult, options: HtmlOptions): string {
  const { lang } = options;
  const unread = options.unread ?? [];
  const counts = countBySeverity(result);
  const groups = groupFindings(resolveAll(result, lang), lang);
  const project = options.projectName ? esc(options.projectName) : "";
  const docTitle = project ? `${esc(UI.reportTitle[lang])}: ${project}` : esc(UI.reportTitle[lang]);
  const gaps = gapsOf(result, unread, options.truncated);
  const tone = counts.critical ? "critical" : counts.warning || hasGaps(gaps) ? "warning" : "ok";
  const body: string[] = [];

  body.push(`<a class="skip" href="#main">${esc(tr(R.skipToFindings, lang))}</a>`);
  body.push(`<div class="wrap">`);
  body.push(`<header><p class="brand">shipbelt · ${esc(UI.tagline[lang])}</p><h1>${docTitle}</h1>`);
  body.push(`<div class="summary ${tone}"><span>${esc(summarySentence(counts, result.stats.filesScanned, result.rules.length, lang, gaps))}</span>`);
  if (counts.critical) body.push(`<p>${esc(tr(R.fixFirst, lang))}</p>`);
  if (result.stats.filesScanned === 0) body.push(`<p>${esc(tr(R.noFiles, lang))}</p>`);
  body.push(`</div>`);
  const kinds = (Object.keys(result.stats.kinds) as (keyof typeof result.stats.kinds)[])
    .filter((kind) => result.stats.kinds[kind] > 0)
    .map((kind) => `${esc(UI.kind[kind][lang])}: ${result.stats.kinds[kind]}`);
  body.push(`<p class="meta">${esc(scannedPhrase(result.stats.filesScanned, lang))}${kinds.length ? ` (${kinds.join(", ")})` : ""}</p>`);
  if (!result.hadGitInfo && result.stats.kinds.env > 0) body.push(`<p class="note">${rich(UI.noGitInfo[lang])}</p>`);
  const notChecked = notCheckedLines(unread, scanErrors(result), lang, options.truncated);
  if (notChecked.length) {
    body.push(`<div class="notice"><p><strong>${esc(tr(R.notChecked, lang))}:</strong></p><ul>${notChecked.map((line) => `<li>${esc(line)}</li>`).join("")}</ul></div>`);
  }
  body.push(`</header>`, `<main id="main">`);
  if (groups.length > 1) body.push(indexHtml(groups, lang));

  let index = 0;
  for (const severity of ["critical", "warning"] as const) {
    const items = groups.filter((g) => g.first.finding.severity === severity);
    if (!items.length) continue;
    const count = items.reduce((n, g) => n + 1 + g.more.length, 0);
    body.push(`<section aria-labelledby="h-${severity}"><h2 id="h-${severity}">${esc(tr(severity === "critical" ? R.criticalHeading : R.warningHeading, lang))} (${count})</h2>`);
    if (severity === "warning") body.push(`<p class="meta">${esc(tr(R.warningIntro, lang))}</p>`);
    for (const group of items) body.push(findingHtml(group, index++, lang));
    body.push(`</section>`);
  }
  if (groups.length) body.push(`<p class="note">${esc(tr(R.copyHint, lang))}</p>`);

  body.push(`<section aria-labelledby="h-manual"><h2 id="h-manual">${esc(UI.manualTitle[lang])}</h2><p>${rich(UI.manualIntro[lang])}</p><ul class="manual">`);
  // Each title is a heading of its own, so it never runs into the text after it.
  for (const check of MANUAL_CHECKS) {
    const sources = links(check.sources ?? []);
    const source = sources ? ` <span class="refs">${esc(UI.source[lang])}: ${sources}</span>` : "";
    body.push(`<li><h3>${esc(check.title[lang])}</h3><p>${rich(check.body[lang])}${source}</p></li>`);
  }
  body.push(`</ul></section>`, `</main>`);
  body.push(
    `<footer><p>${esc(UI.privacy[lang])}</p><p>${esc(tr(R.generatedBy, lang, { version: VERSION }))} · <a href="https://github.com/grhr0/shipbelt" rel="noopener noreferrer">github.com/grhr0/shipbelt</a></p></footer>`,
  );
  body.push(`</div>`, `<div id="live" class="sr-only" aria-live="polite"></div>`);

  const csp = `default-src 'none'; style-src 'unsafe-inline'; script-src '${SCRIPT_HASH}'; img-src data:; base-uri 'none'; form-action 'none'`;
  return `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<meta name="referrer" content="no-referrer">
<meta name="generator" content="shipbelt ${esc(VERSION)}">
<title>${docTitle}</title>
<style>${CSS}</style>
</head>
<body>
${body.join("\n")}
<script>${SCRIPT}</script>
</body>
</html>
`;
}
