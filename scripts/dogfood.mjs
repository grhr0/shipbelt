#!/usr/bin/env node
// Runs the built CLI the way users do, on the two sample projects:
//   - tasknest (one deliberate example of every problem) must exit with 1 and report
//     every implemented check,
//   - its clean twin must exit with 0 and report nothing,
//   - no report, in any format, may contain a full secret from the sample,
//   - reports saved inside the project don't change the next scan.
// Usage: npm run build --workspace packages/cli && npm run dogfood
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(root, "packages/cli/dist/cli.js");
const generated = join(root, "fixtures/.generated");
const vulnerable = join(generated, "tasknest");
const clean = join(generated, "clean");

const failures = [];
const fail = (message) => failures.push(message);

function shipbelt(...args) {
  const result = spawnSync(process.execPath, [cli, ...args], {
    cwd: root,
    encoding: "utf8",
    env: { ...process.env, NO_COLOR: "1", LANG: "en_US.UTF-8", LC_ALL: "" },
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

function parse(label, text) {
  try {
    return JSON.parse(text);
  } catch {
    fail(`${label}: output is not valid JSON`);
    return null;
  }
}

function filesUnder(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? filesUnder(path) : [path];
  });
}

if (!existsSync(cli)) {
  console.error("dogfood: the CLI is not built yet. Run: npm run build --workspace packages/cli");
  process.exit(1);
}

// 1. Write both sample projects with the CLI itself (fixtures/.generated is gitignored).
rmSync(vulnerable, { recursive: true, force: true });
rmSync(clean, { recursive: true, force: true });
mkdirSync(generated, { recursive: true });
for (const [flag, dir] of [["--write-sample", vulnerable], ["--write-clean-sample", clean]]) {
  const result = shipbelt(flag, dir);
  if (result.code !== 0) {
    console.error(`dogfood: ${flag} failed (exit ${result.code}):\n${result.stderr}`);
    process.exit(1);
  }
}

// 2. Which checks are implemented (rules still being written have the title "TODO").
const rules = parse("--list-rules", shipbelt("--list-rules", "--format", "json").stdout) ?? [];
const implemented = rules.filter((rule) => rule.title !== "TODO").map((rule) => rule.id);
const pending = rules.filter((rule) => rule.title === "TODO").map((rule) => rule.id);

// 3. The vulnerable sample: exit 1 and every implemented check fires.
const vuln = shipbelt(vulnerable, "--format", "json");
if (vuln.code !== 1) fail(`tasknest: expected exit code 1, got ${vuln.code}\n${vuln.stderr}`);
const vulnReport = parse("tasknest --format json", vuln.stdout);
if (vulnReport) {
  const fired = new Set(vulnReport.findings.map((finding) => finding.ruleId));
  for (const id of implemented) if (!fired.has(id)) fail(`tasknest: check "${id}" reported nothing`);
  if (vulnReport.summary.critical < 1) fail("tasknest: expected at least one critical finding");
}

// 4. The clean twin: exit 0 and no findings, even with --fail-on warning.
const cleanRun = shipbelt(clean, "--format", "json", "--fail-on", "warning");
if (cleanRun.code !== 0) fail(`clean: expected exit code 0, got ${cleanRun.code}\n${cleanRun.stderr}`);
const cleanReport = parse("clean --format json", cleanRun.stdout);
if (cleanReport && cleanReport.findings.length !== 0) {
  fail(`clean: expected no findings, got ${cleanReport.findings.map((f) => `${f.ruleId} in ${f.file}:${f.line}`).join(", ")}`);
}

// 5. No report format may print a full secret.
const SECRET_PATTERNS = [
  /\bsk-(?:proj|ant|svcacct|admin)-[A-Za-z0-9_-]{20,}/g,
  /\b[sr]k_live_[A-Za-z0-9]{20,}/g,
  /\bsb_secret_[A-Za-z0-9_-]{20,}/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}/g,
  /\bgh[pousr]_[A-Za-z0-9]{36}\b/g,
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\bgsk_[A-Za-z0-9]{40,}/g,
  /^[A-Za-z0-9+/]{60,}$/gm,
];
const secrets = new Set();
for (const path of filesUnder(vulnerable)) {
  const text = readFileSync(path, "utf8");
  for (const pattern of SECRET_PATTERNS) for (const match of text.matchAll(pattern)) secrets.add(match[0]);
}
if (secrets.size === 0) fail("tasknest: found no secrets in the sample to check the reports against");
for (const format of ["text", "markdown", "html", "json", "sarif"]) {
  for (const lang of ["en", "pl"]) {
    const result = shipbelt(vulnerable, "--format", format, "--lang", lang, "--fail-on", "none");
    if (result.code !== 0) fail(`tasknest --format ${format} --lang ${lang}: exit code ${result.code}\n${result.stderr}`);
    for (const secret of secrets) {
      if (result.stdout.includes(secret) || result.stderr.includes(secret)) {
        fail(`tasknest --format ${format} --lang ${lang}: the report contains a full secret (${secret.slice(0, 8)}…)`);
      }
    }
  }
}

// 6. Reports saved inside the project, the way the README suggests, are skipped by the
//    next scan: their masked excerpts and quoted file names must not turn into findings.
const before = vulnReport?.findings ?? [];
for (const [format, file] of [["html", "shipbelt-report.html"], ["markdown", "shipbelt-report.md"], ["json", "shipbelt.json"], ["sarif", "shipbelt.sarif"], ["text", "raport.txt"]]) {
  const result = shipbelt(vulnerable, "--format", format, "--lang", format === "text" ? "pl" : "en", "--out", join(vulnerable, file));
  if (result.code !== 1) fail(`tasknest --out ${file}: expected exit code 1, got ${result.code}\n${result.stderr}`);
}
const again = parse("tasknest after saving reports", shipbelt(vulnerable, "--format", "json").stdout);
if (again && JSON.stringify(again.findings) !== JSON.stringify(before)) {
  fail(`tasknest: saving reports in the project changed the findings (${before.length} → ${again.findings.length})`);
}

if (failures.length) {
  console.error(`dogfood: ${failures.length} problem(s):\n- ${failures.join("\n- ")}`);
  process.exit(1);
}
const count = vulnReport?.findings.length ?? 0;
console.log(
  `dogfood: OK. tasknest: ${count} findings from all ${implemented.length} implemented checks (exit 1); clean twin: no findings (exit 0); ` +
    `no full secret in any report format (${secrets.size} secrets checked).` +
    (pending.length ? ` Not implemented yet: ${pending.join(", ")}.` : ""),
);
