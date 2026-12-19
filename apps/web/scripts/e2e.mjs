#!/usr/bin/env node
/**
 * End-to-end check of the built web app, in a real Chromium, under the production
 * headers (Content-Security-Policy with connect-src 'none').
 *
 *   node scripts/e2e.mjs [--no-build] [--screenshots <dir>]
 *
 * Uses the globally installed Playwright (it is not a dependency of this repo).
 * Fake keys are assembled at run time, so this file holds no key-shaped string.
 */
import { spawnSync, execSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { APP_DIR, DIST_DIR, startServer } from "./serve.mjs";

const require = createRequire(import.meta.url);
const REPO = resolve(APP_DIR, "../..");

function loadPlaywright() {
  try {
    return require("playwright");
  } catch {
    const globalRoot = execSync("npm root -g", { encoding: "utf8" }).trim();
    return require(join(globalRoot, "playwright"));
  }
}

const { chromium } = loadPlaywright();
const { zipSync, strToU8 } = require("fflate");

const args = process.argv.slice(2);
const shotsArg = args.indexOf("--screenshots");
const SHOTS = resolve(shotsArg >= 0 ? args[shotsArg + 1] : join(APP_DIR, "test-results", "screenshots"));
mkdirSync(SHOTS, { recursive: true });

// ---------------------------------------------------------------- helpers

let failures = 0;
function check(condition, message) {
  if (condition) console.log(`  ok   ${message}`);
  else {
    failures++;
    console.log(`  FAIL ${message}`);
  }
}

const BASE62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
function random(length, seed) {
  let a = seed >>> 0;
  let out = "";
  for (let i = 0; i < length; i++) {
    a = (Math.imul(a, 1664525) + 1013904223) >>> 0;
    out += BASE62[a % BASE62.length];
  }
  return out;
}
/** A fake Stripe live secret key, built from parts so no complete key is ever written here. */
const fakeStripeKey = (seed) => ["sk", "_live_", random(99, seed)].join("");

/**
 * Rules that are finished: neither the rule nor its part of the sample project is still the
 * "TODO" placeholder. (While the engine is being built, some rules may be in progress.)
 */
function implementedRules() {
  const core = join(REPO, "packages/core/src");
  const read = (path) => {
    try {
      return readFileSync(path, "utf8");
    } catch {
      return "";
    }
  };
  return readdirSync(join(core, "rules"))
    .filter((name) => name.endsWith(".ts") && name !== "index.ts")
    .filter((name) => !/title:\s*\{\s*en:\s*"TODO"/.test(read(join(core, "rules", name))))
    .filter((name) => !/^\/\/ TODO: files of the sample project/m.test(read(join(core, "sample/files", name))))
    .map((name) => name.replace(/\.ts$/, ""));
}

/** Each finished rule's main English title, as written in its source ({placeholders} included). */
function ruleTitles() {
  const dir = join(REPO, "packages/core/src/rules");
  return implementedRules()
    .map((id) => /title:\s*\{\s*en:\s*"([^"]+)"/.exec(readFileSync(join(dir, `${id}.ts`), "utf8"))?.[1])
    .filter(Boolean);
}

/** A small project as an AI builder exports it: one top-level folder, plus things that must be skipped. */
function projectFiles() {
  return {
    "package.json": JSON.stringify({ name: "demo-app", private: true, dependencies: { react: "^19.0.0" }, devDependencies: { vite: "^7.0.0" } }, null, 2),
    "src/main.tsx": 'import "./lib/pay";\nconsole.log("hello");\n',
    "src/lib/pay.ts": `import Stripe from "stripe";\n\nexport const stripe = new Stripe("${fakeStripeKey(7)}");\n`,
    "node_modules/some-lib/index.js": `module.exports = "${fakeStripeKey(8)}";\n`,
    ".git/config": `[remote "origin"]\n  token = ${fakeStripeKey(9)}\n`,
    "README.md": "# demo-app\n",
  };
}

function buildZip({ bomb = false } = {}) {
  const tree = {};
  for (const [path, content] of Object.entries(projectFiles())) tree[`demo-app-main/${path}`] = strToU8(content);
  tree["demo-app-main/public/logo.png"] = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0, 0, 0, 0]);
  if (bomb) {
    // Declared as 1 KB in the directory, but unpacks to 2 MB: must be skipped, not inflated.
    tree["demo-app-main/src/bomb.ts"] = new Uint8Array(2 * 1024 * 1024).fill(0x61);
    // Declared larger than the per-file limit: must be skipped before unpacking.
    tree["demo-app-main/dist/huge.js"] = new Uint8Array(6 * 1024 * 1024).fill(0x62);
  }
  const zip = zipSync(tree, { level: 9 });
  if (bomb) lieAboutSize(zip, "demo-app-main/src/bomb.ts", 1024);
  return Buffer.from(zip);
}

/** Overwrite the declared uncompressed size of one entry in the ZIP's central directory. */
function lieAboutSize(zip, name, size) {
  const view = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  const target = new TextEncoder().encode(name);
  for (let p = 0; p + 46 < zip.length; p++) {
    if (view.getUint32(p, true) !== 0x02014b50) continue;
    const nameLength = view.getUint16(p + 28, true);
    const entryName = zip.subarray(p + 46, p + 46 + nameLength);
    if (entryName.length === target.length && entryName.every((b, i) => b === target[i])) {
      view.setUint32(p + 24, size, true);
      return;
    }
  }
  throw new Error(`entry ${name} not found`);
}

/** The long, unbreakable migration name Supabase gives (it must wrap, not be cut off on phones). */
const MIGRATION = "supabase/migrations/20260101000000_create_the_whole_application_schema.sql";

/** A project with one problem repeated in many places: several tables without Row Level Security. */
function groupedZip() {
  const tables = ["profiles", "projects", "tasks", "comments", "invoices", "teams", "members", "files"];
  const sql = tables.map((t) => `create table public.${t} (\n  id bigint primary key\n);\n`).join("\n");
  return Buffer.from(
    zipSync({
      "my-saas/package.json": strToU8(JSON.stringify({ name: "my-saas", dependencies: { react: "^19.0.0", "@supabase/supabase-js": "^2.0.0" }, devDependencies: { vite: "^7.0.0" } })),
      [`my-saas/${MIGRATION}`]: strToU8(sql),
      "my-saas/src/lib/pay.ts": strToU8(`export const key = "${fakeStripeKey(11)}";\n`),
    }),
  );
}

/** Elements whose text runs past the page or their own box: unreadable on a phone. */
async function overflowingText(page) {
  return page.evaluate(() => {
    const width = document.documentElement.clientWidth;
    return [...document.querySelectorAll("main p, main li, main h2, main h3, main code")]
      .filter((el) => el.getClientRects().length > 0 && !el.closest("pre, .tabs"))
      .filter((el) => el.getBoundingClientRect().right > width + 1 || el.scrollWidth > el.clientWidth + 1)
      .map((el) => `${el.tagName}.${el.className}: ${el.textContent.slice(0, 60)}`);
  });
}

/** Drop one file on the page, as a browser does. */
async function dropFile(page, name, bytes) {
  await page.evaluate(
    ([fileName, data]) => {
      const file = new File([new Uint8Array(data)], fileName);
      const transfer = new DataTransfer();
      transfer.items.add(file);
      for (const type of ["dragenter", "dragover", "drop"]) {
        window.dispatchEvent(new DragEvent(type, { dataTransfer: transfer, bubbles: true, cancelable: true }));
      }
    },
    [name, [...bytes]],
  );
}

function writeFolder(root) {
  for (const [path, content] of Object.entries(projectFiles())) {
    const full = join(root, "demo-folder", path);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, content);
  }
  return join(root, "demo-folder");
}

// ---------------------------------------------------------------- run

if (!args.includes("--no-build")) {
  console.log("Building…");
  const build = spawnSync("npm", ["run", "build"], { cwd: APP_DIR, stdio: "inherit" });
  if (build.status !== 0) process.exit(build.status ?? 1);
}

const { origin, close } = await startServer();
console.log(`Serving dist/ at ${origin} with the production headers`);

const browser = await chromium.launch();
const foreignRequests = [];
const consoleErrors = [];

async function newPage(options) {
  const context = await browser.newContext({ deviceScaleFactor: 1, ...options });
  await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin });
  const page = await context.newPage();
  await page.addInitScript(() => {
    window.__csp = [];
    document.addEventListener("securitypolicyviolation", (event) => {
      window.__csp.push(`${event.violatedDirective} ${event.blockedURI}`);
    });
  });
  page.on("request", (request) => {
    const url = request.url();
    if (!url.startsWith(origin) && !url.startsWith("data:") && !url.startsWith("blob:")) foreignRequests.push(url);
  });
  page.on("console", (message) => {
    if (message.type() === "error") consoleErrors.push(message.text());
  });
  page.on("pageerror", (error) => consoleErrors.push(String(error)));
  return { context, page };
}

async function cspViolations(page) {
  return page.evaluate(() => window.__csp);
}

const shot = (page, name) => page.screenshot({ path: join(SHOTS, `${name}.png`), fullPage: true });

async function waitForResults(page) {
  await page.locator("#results-title").waitFor({ state: "visible", timeout: 20_000 });
}

const rules = implementedRules();
const zipBuffer = buildZip();
const bombBuffer = buildZip({ bomb: true });
const tmp = mkdtempSync(join(tmpdir(), "shipbelt-e2e-"));

try {
  // ------------------------------------------------ desktop, English
  console.log("\nDesktop (1440), English");
  {
    const { context, page } = await newPage({ viewport: { width: 1440, height: 900 }, locale: "en-US", colorScheme: "light" });
    const response = await page.goto(`${origin}/?lang=en`);
    const csp = response?.headers()["content-security-policy"] ?? "";
    check(csp.includes("connect-src 'none'"), "page is served with connect-src 'none'");
    check(csp.includes("script-src 'self'") && !csp.includes("unsafe-inline"), "no unsafe-inline in the CSP");
    await page.getByRole("heading", { level: 1 }).waitFor();
    check((await page.locator("html").getAttribute("lang")) === "en", "<html lang> is en");
    check(await page.getByText("A seatbelt for shipping vibecoded apps").isVisible(), "hero shows the tagline");
    check(await page.getByText("Nothing is uploaded and no network requests are made.").first().isVisible(), "hero shows the privacy promise");
    await shot(page, "landing-en-desktop");

    // The rules' texts are most of the code: the start page leaves them for the report.
    const startScripts = await page.evaluate(() =>
      performance.getEntriesByType("resource").map((entry) => new URL(entry.name).pathname).filter((path) => path.endsWith(".js")),
    );
    const startCode = startScripts.map((path) => readFileSync(join(DIST_DIR, path), "utf8")).join("\n");
    const titles = ruleTitles();
    check(startScripts.length > 0 && titles.length > 0 && titles.every((title) => !startCode.includes(title)), "the start page loads without the rules' texts");

    // Keyboard: the drop zone's buttons are reachable with Tab.
    await page.keyboard.press("Tab"); // skip link
    await page.keyboard.press("Tab"); // logo
    let reached = false;
    for (let i = 0; i < 8 && !reached; i++) {
      await page.keyboard.press("Tab");
      reached = await page.evaluate(() => document.activeElement?.textContent?.includes("Choose a folder") ?? false);
    }
    check(reached, "the folder button is reachable by keyboard");

    await page.getByRole("button", { name: "Try it on a sample project" }).click();
    await waitForResults(page);
    check((await page.evaluate(() => document.activeElement?.id)) === "results-title", "focus moves to the report title");
    const found = await page.locator("article.finding").evaluateAll((cards) => cards.map((c) => c.getAttribute("data-rule")));
    check(found.length > 0, `sample scan shows findings (${found.length})`);
    for (const rule of rules) check(found.includes(rule), `sample triggers ${rule}`);
    check(await page.locator(".finding .excerpt-code").first().isVisible(), "finding shows a code excerpt");
    check((await page.locator(".finding .excerpt-code").allTextContents()).every((t) => !/sk_live_[A-Za-z0-9]{20,}/.test(t)), "excerpts are masked");
    check(await page.getByRole("heading", { name: "Check these by hand" }).isVisible(), "manual checks are listed");
    check(await page.getByText("No git information").isVisible(), "the no-git note is shown");
    check((await page.locator("[data-testid=summary]").textContent())?.includes("critical"), "summary line is shown");

    // Prompt tabs: arrow keys move between tools, Copy copies the visible prompt.
    const firstCard = page.locator("article.finding").first();
    await firstCard.getByRole("tab").first().focus();
    await page.keyboard.press("ArrowRight");
    check((await firstCard.getByRole("tab", { selected: true }).textContent()) === "Lovable, Bolt, v0, Replit", "ArrowRight selects the next prompt tab");
    const promptText = await firstCard.locator(".prompt-text").textContent();
    await firstCard.getByRole("button", { name: "Copy" }).click();
    check(await firstCard.getByText("Copied").first().isVisible(), "Copy button says Copied");
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    check(clip === promptText, "the prompt is on the clipboard");
    await shot(page, "results-en-desktop");

    // Report downloads are built in the tab (blob: URLs), never fetched.
    if ((await page.getByRole("button", { name: "Markdown" }).count()) > 0) {
      for (const [label, ext] of [["Markdown", "md"], ["HTML", "html"], ["JSON", "json"]]) {
        const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: label, exact: true }).click()]);
        const text = readFileSync(await download.path(), "utf8");
        check(download.suggestedFilename() === `shipbelt-tasknest.${ext}`, `${label} report downloads as ${download.suggestedFilename()}`);
        check(text.length > 500 && !/sk_live_[A-Za-z0-9]{20,}/.test(text), `${label} report has content and masked keys`);
        if (ext === "json") check(JSON.parse(text).findings?.length === found.length, "JSON report lists every finding");
      }
    } else console.log("  skip report downloads (the engine has no renderers)");

    // ------------------------------------------------ switch to Polish
    console.log("\nDesktop (1440), Polish");
    await page.getByRole("button", { name: "PL", exact: true }).click();
    check(await page.getByRole("heading", { name: "Raport bezpieczeństwa shipbelt" }).isVisible(), "report title is in Polish");
    check(await page.getByText("Sprawdź to ręcznie").isVisible(), "manual checks are in Polish");
    check((await page.locator("html").getAttribute("lang")) === "pl", "<html lang> is pl");
    check((await page.evaluate(() => localStorage.getItem("shipbelt-lang"))) === "pl", "the language choice is remembered");
    await shot(page, "results-pl-desktop");

    // ------------------------------------------------ ZIP upload
    console.log("\nZIP upload");
    await page.getByRole("button", { name: "Sprawdź inny projekt" }).click();
    check(await page.getByText("Wypróbuj na przykładowym projekcie").isVisible(), "back on the start page, in Polish");
    await shot(page, "landing-pl-desktop");
    await page.locator("[data-testid=zip-input]").setInputFiles({ name: "demo-app-main.zip", mimeType: "application/zip", buffer: zipBuffer });
    await waitForResults(page);
    const zipFindings = await page.locator("article.finding").evaluateAll((cards) =>
      cards.map((c) => ({ rule: c.getAttribute("data-rule"), where: c.querySelector(".finding-location code")?.textContent })),
    );
    check(zipFindings.some((f) => f.rule === "hardcoded-secret" && f.where === "src/lib/pay.ts:3"), "ZIP: key found at src/lib/pay.ts:3 (top folder stripped)");
    check(zipFindings.every((f) => !f.where?.includes("node_modules") && !f.where?.includes(".git/")), "ZIP: node_modules and .git are not read");
    check(await page.getByText("demo-app-main").first().isVisible(), "ZIP: project name is shown");

    // ------------------------------------------------ ZIP bomb protection
    console.log("\nZIP size checks");
    await page.getByRole("button", { name: "Sprawdź inny projekt" }).click();
    await page.getByRole("button", { name: "EN", exact: true }).click();
    await page.locator("[data-testid=zip-input]").setInputFiles({ name: "bomb.zip", mimeType: "application/zip", buffer: bombBuffer });
    await waitForResults(page);
    check(await page.getByText("couldn't be unpacked safely").isVisible(), "an entry larger than declared is skipped");
    check(await page.getByText("larger than 5 MB was skipped").isVisible(), "an entry declared above 5 MB is skipped");
    // The downloaded reports name the skipped entries too, like the page says it skipped them.
    {
      const [json] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "JSON", exact: true }).click()]);
      const notChecked = (JSON.parse(readFileSync(await json.path(), "utf8")).notChecked ?? []).map((entry) => `${entry.path} ${entry.reason}`).sort();
      check(notChecked.join(", ") === "dist/huge.js too-large, src/bomb.ts unreadable", `the JSON download lists the skipped entries (${notChecked.join(", ")})`);
      const [md] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Markdown", exact: true }).click()]);
      const markdown = readFileSync(await md.path(), "utf8");
      check(markdown.includes("dist/huge.js (over 5 MB)") && markdown.includes("src/bomb.ts (couldn't be read)"), "the Markdown download names the skipped entries");
    }

    // ------------------------------------------------ not a ZIP
    await page.getByRole("button", { name: "Check another project" }).click();
    await page.locator("[data-testid=zip-input]").setInputFiles({ name: "broken.zip", mimeType: "application/zip", buffer: Buffer.from("not a zip at all") });
    await page.getByRole("alert").waitFor();
    check((await page.getByRole("alert").textContent())?.includes("doesn't look like a ZIP"), "a broken ZIP shows a clear error");

    // ------------------------------------------------ folder upload (webkitdirectory)
    console.log("\nFolder upload");
    const folder = writeFolder(tmp);
    await page.locator("[data-testid=folder-input]").setInputFiles(folder);
    await waitForResults(page);
    const folderFindings = await page.locator("article.finding .finding-location code").allTextContents();
    check(folderFindings.includes("src/lib/pay.ts:3"), "folder: key found at src/lib/pay.ts:3");
    check(folderFindings.every((where) => !where.includes("node_modules") && !where.includes(".git/")), "folder: node_modules and .git are skipped");

    // ------------------------------------------------ drag and drop of a ZIP
    console.log("\nDrag and drop");
    await page.getByRole("button", { name: "Check another project" }).click();
    await page.evaluate((bytes) => {
      const file = new File([new Uint8Array(bytes)], "dropped.zip", { type: "application/zip" });
      const data = new DataTransfer();
      data.items.add(file);
      for (const type of ["dragenter", "dragover", "drop"]) {
        window.dispatchEvent(new DragEvent(type, { dataTransfer: data, bubbles: true, cancelable: true }));
      }
    }, [...zipBuffer]);
    await waitForResults(page);
    check((await page.locator("article.finding .finding-location code").allTextContents()).includes("src/lib/pay.ts:3"), "a dropped ZIP is scanned");

    // ------------------------------------------------ browser Back and Forward
    console.log("\nHistory");
    await page.goBack();
    await page.getByRole("button", { name: "Try it on a sample project" }).waitFor();
    check(page.url().startsWith(origin), "Back from the report returns to the start page, not away from the site");
    await page.goForward();
    await waitForResults(page);
    check((await page.locator("article.finding .finding-location code").allTextContents()).includes("src/lib/pay.ts:3"), "Forward shows the same report again");
    await page.getByRole("button", { name: "Check another project" }).click();
    check(await page.getByRole("button", { name: "Try it on a sample project" }).isVisible(), "Check another project still works");

    // ------------------------------------------------ plural forms
    const one = { "one/package.json": strToU8('{"devDependencies":{"vite":"^7.0.0"}}'), "one/src/a.ts": strToU8(`export const k = "${fakeStripeKey(12)}";\n`) };
    await page.locator("[data-testid=zip-input]").setInputFiles({ name: "one.zip", mimeType: "application/zip", buffer: Buffer.from(zipSync(one)) });
    await waitForResults(page);
    const summary = await page.locator("[data-testid=summary]").textContent();
    check(summary === "Found 1 critical problem in 2 scanned files.", `the summary uses plural forms ("${summary}")`);
    await page.getByRole("button", { name: "Check another project" }).click();

    // ------------------------------------------------ archives the browser can't open
    console.log("\nOther archives");
    for (const name of ["project.rar", "project.tar.gz"]) {
      await dropFile(page, name, Buffer.from("Rar!\u001a\u0007\u0000 not really"));
      await page.getByRole("alert").waitFor();
      check((await page.getByRole("alert").textContent())?.includes("can only open ZIP archives"), `${name}: says only ZIP can be opened`);
    }
    const nested = Buffer.from(zipSync({ "download/app.zip": zipSync({ "app/src/a.ts": strToU8("x") }) }));
    await page.locator("[data-testid=zip-input]").setInputFiles({ name: "bundle.zip", mimeType: "application/zip", buffer: nested });
    await page.getByRole("alert").filter({ hasText: "only holds another archive" }).waitFor();
    check(true, "a ZIP that only holds another ZIP says so");

    check((await cspViolations(page)).length === 0, `no CSP violations on desktop ${JSON.stringify(await cspViolations(page))}`);
    await context.close();
  }

  // ------------------------------------------------ clean project
  console.log("\nClean project");
  {
    const { context, page } = await newPage({ viewport: { width: 1440, height: 900 }, colorScheme: "dark" });
    await page.goto(`${origin}/?lang=en`);
    await shot(page, "landing-en-desktop-dark");
    const clean = { "clean-app/package.json": strToU8('{"name":"clean","dependencies":{"vite":"^7.0.0"}}'), "clean-app/src/main.ts": strToU8('console.log("hi");\n') };
    await page.locator("[data-testid=zip-input]").setInputFiles({ name: "clean-app.zip", mimeType: "application/zip", buffer: Buffer.from(zipSync(clean)) });
    await waitForResults(page);
    check(await page.getByRole("heading", { name: "No problems found" }).isVisible(), "clean project shows the clean state");
    await shot(page, "results-clean-en-desktop-dark");
    await page.getByRole("button", { name: "Check another project" }).click();
    await page.getByRole("button", { name: "Try it on a sample project" }).click();
    await waitForResults(page);
    await shot(page, "results-en-desktop-dark");
    check((await cspViolations(page)).length === 0, "no CSP violations in dark mode");
    await context.close();
  }

  // ------------------------------------------------ mobile
  for (const lang of ["en", "pl"]) {
    console.log(`\nMobile (390), ${lang === "en" ? "English" : "Polish"}`);
    const { context, page } = await newPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, colorScheme: "light" });
    await page.goto(`${origin}/?lang=${lang}`);
    await page.getByRole("heading", { level: 1 }).waitFor();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    check(overflow <= 0, `no horizontal scroll on the start page (${overflow}px)`);
    await shot(page, `landing-${lang}-mobile`);
    await page.getByRole("button", { name: lang === "en" ? "Try it on a sample project" : "Wypróbuj na przykładowym projekcie" }).click();
    await waitForResults(page);
    const overflowResults = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    check(overflowResults <= 0, `no horizontal scroll on the results (${overflowResults}px)`);
    await shot(page, `results-${lang}-mobile`);
    check((await cspViolations(page)).length === 0, "no CSP violations on mobile");
    await context.close();
  }

  // ------------------------------------------------ a problem repeated in many places
  for (const [label, viewport, isMobile] of [
    ["desktop", { width: 1440, height: 900 }, false],
    ["mobile", { width: 390, height: 844 }, true],
    ["360", { width: 360, height: 740 }, false],
  ]) {
    for (const lang of ["en", "pl"]) {
      console.log(`\nGrouped findings, ${label}, ${lang}`);
      const { context, page } = await newPage({ viewport, isMobile, hasTouch: isMobile });
      await page.goto(`${origin}/?lang=${lang}`);
      await page.locator("[data-testid=zip-input]").setInputFiles({ name: "my-saas.zip", mimeType: "application/zip", buffer: groupedZip() });
      await waitForResults(page);
      const cards = await page.locator("article.finding").evaluateAll((all) => all.map((c) => c.getAttribute("data-rule")));
      check(cards.filter((rule) => rule === "supabase-rls").length === 1, `8 tables without RLS are one card (${cards.join(", ")})`);
      const more = page.locator(".more-places-list li");
      check((await more.count()) === 7, `the card lists the 7 other places (${await more.count()})`);
      check(await page.locator(".finding-index-more").first().isVisible(), "the list at the top shows how many more places");
      const summary = await page.locator("[data-testid=summary]").textContent();
      check(summary?.includes(lang === "en" ? "1 critical problem and 8 warnings" : "1 problem krytyczny i 8 ostrzeżeń"), `the summary still counts every finding (${summary})`);
      const overflow = await overflowingText(page);
      check(overflow.length === 0, `no text runs off the page ${overflow.length ? JSON.stringify(overflow.slice(0, 3)) : ""}`);
      const pageOverflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      check(pageOverflow <= 0, `no horizontal scroll (${pageOverflow}px)`);
      if (label !== "360") {
        await page.locator("article.finding[data-rule=supabase-rls]").scrollIntoViewIfNeeded();
        await page.locator("article.finding[data-rule=supabase-rls]").screenshot({ path: join(SHOTS, `grouped-${lang}-${label}.png`) });
        await shot(page, `grouped-page-${lang}-${label}`);
      }
      const back = page.locator("article.finding").first().getByRole("link", { name: lang === "en" ? "Back to the list" : "Wróć do listy" });
      await back.click();
      check((await page.evaluate(() => document.activeElement?.id)) === "finding-index-title", "a card's link goes back to the list");
      check((await cspViolations(page)).length === 0, "no CSP violations");
      await context.close();
    }
  }

  // ------------------------------------------------ 360 px
  {
    const { context, page } = await newPage({ viewport: { width: 360, height: 740 }, isMobile: true, hasTouch: true });
    await page.goto(`${origin}/?lang=pl`);
    await page.getByRole("button", { name: "Wypróbuj na przykładowym projekcie" }).click();
    await waitForResults(page);
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    check(overflow <= 0, `360 px: no horizontal scroll (${overflow}px)`);
    await context.close();
  }

  console.log("\nNetwork and console");
  check(foreignRequests.length === 0, `no request left ${origin} ${foreignRequests.length ? JSON.stringify(foreignRequests) : ""}`);
  check(consoleErrors.length === 0, `no console errors ${consoleErrors.length ? JSON.stringify(consoleErrors) : ""}`);
} catch (error) {
  failures++;
  console.error(error);
} finally {
  await browser.close();
  await close();
  rmSync(tmp, { recursive: true, force: true });
}

console.log(`\nScreenshots: ${SHOTS}`);
if (failures > 0) {
  console.log(`${failures} check(s) failed`);
  process.exit(1);
}
console.log("All checks passed");
