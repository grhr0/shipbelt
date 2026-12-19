import { execFileSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
  cleanSampleProject,
  createFake,
  findProviderSecrets,
  findSupabaseSecrets,
  RULES,
  ruleSummary,
  sampleProject,
  VERSION,
  type SourceFile,
} from "@shipbelt/core";
import { langFromEnv, parseArgs } from "../src/args.js";
import { gitFileInfo, gitInfo, trustedGit } from "../src/git.js";
import { main, type Io } from "../src/main.js";
import { walk } from "../src/walk.js";

const temps: string[] = [];
afterAll(() => {
  for (const dir of temps) rmSync(dir, { recursive: true, force: true });
});

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "shipbelt-cli-"));
  temps.push(dir);
  return dir;
}

function writeProject(dir: string, files: SourceFile[]): string {
  for (const file of files) {
    const path = join(dir, file.path);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, file.content);
  }
  return dir;
}

interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

async function run(argv: string[], options: Partial<Io> = {}): Promise<RunResult> {
  let stdout = "";
  let stderr = "";
  const code = await main(argv, {
    stdout: (text) => (stdout += text),
    stderr: (text) => (stderr += text),
    cwd: options.cwd ?? process.cwd(),
    env: options.env ?? {},
    isTTY: options.isTTY ?? false,
    ...(options.columns ? { columns: options.columns } : {}),
    ...(options.locale ? { locale: options.locale } : {}),
  });
  return { code, stdout, stderr };
}

const hasGit = (() => {
  try {
    execFileSync("git", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();

function git(cwd: string, ...args: string[]) {
  execFileSync("git", ["-c", "user.email=test@example.invalid", "-c", "user.name=test", "-c", "init.defaultBranch=main", ...args], {
    cwd,
    stdio: "ignore",
  });
}

/** Every secret in the sample project: no output may contain any of them in full. */
const SECRETS = sampleProject().flatMap((file) => [
  ...findProviderSecrets(file.content).map((m) => m.value),
  ...findSupabaseSecrets(file.content).map((m) => m.value),
]);

function expectNoSecrets(text: string) {
  for (const secret of SECRETS) expect(text).not.toContain(secret);
}

const vulnerableDir = writeProject(tempDir(), sampleProject());
const cleanDir = writeProject(tempDir(), cleanSampleProject());
const ANSI = /\u001b\[/;

describe("parseArgs", () => {
  it("reads flags in both --flag value and --flag=value forms", () => {
    const { options, errors } = parseArgs(["app", "--format=json", "--lang", "pl", "--fail-on", "warning", "--rules", "a, b", "--quiet", "--no-color"]);
    expect(errors).toEqual([]);
    expect(options).toMatchObject({ path: "app", format: "json", lang: "pl", failOn: "warning", rules: ["a", "b"], quiet: true, color: false });
  });

  it("reports problems instead of throwing", () => {
    expect(parseArgs(["--format", "pdf"]).errors).toHaveLength(1);
    expect(parseArgs(["--out"]).errors).toHaveLength(1);
    expect(parseArgs(["--out", "--quiet"]).errors).toHaveLength(1);
    expect(parseArgs(["--bogus"]).errors).toHaveLength(1);
    expect(parseArgs(["a", "b"]).errors).toHaveLength(1);
    expect(parseArgs(["--demo", "a"]).errors).toHaveLength(1);
    expect(parseArgs(["--quiet=yes"]).errors).toHaveLength(1);
  });

  it("treats everything after -- as the folder", () => {
    expect(parseArgs(["--", "--weird-folder"]).options.path).toBe("--weird-folder");
  });

  it("picks the language from the environment", () => {
    expect(langFromEnv({ LANG: "pl_PL.UTF-8" })).toBe("pl");
    expect(langFromEnv({ LC_ALL: "pl_PL.UTF-8", LANG: "en_US.UTF-8" })).toBe("pl");
    expect(langFromEnv({ LC_ALL: "en_US.UTF-8", LANG: "pl_PL.UTF-8" })).toBe("en");
    expect(langFromEnv({ LANG: "de_DE.UTF-8" })).toBe("en");
    expect(langFromEnv({})).toBe("en");
  });

  it("falls back to the system's locale when no locale variable is set (cmd and PowerShell on Windows)", async () => {
    expect(langFromEnv({}, "pl-PL")).toBe("pl");
    expect(langFromEnv({}, "en-US")).toBe("en");
    // A locale variable still wins: LANG=C means English on a Polish system.
    expect(langFromEnv({ LANG: "C" }, "pl-PL")).toBe("en");
    expect(langFromEnv({ LANG: "pl_PL.UTF-8" }, "en-US")).toBe("pl");
    expect((await run(["--demo", "--quiet"], { locale: "pl-PL" })).stdout).toMatch(/^✖ Znaleziono/);
    expect((await run(["--demo", "--quiet"], { locale: "en-US" })).stdout).toMatch(/^✖ Found/);
  });
});

describe("shipbelt <folder>", () => {
  it("reports the sample project's problems and exits with 1", async () => {
    const result = await run([vulnerableDir]);
    expect(result.code).toBe(1);
    expect(result.stdout).toContain("Critical problems");
    expect(result.stdout).toContain("src/lib/supabaseAdmin.ts:");
    expect(result.stdout).toContain("Prompt for your AI tool");
    expect(result.stdout).toMatch(/✖ Found \d+ critical/);
    expect(result.stdout).not.toMatch(ANSI);
    expectNoSecrets(result.stdout + result.stderr);
  });

  it("exits with 0 for the clean twin", async () => {
    const result = await run([cleanDir]);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("No problems found");
  });

  it("scans the current folder by default", async () => {
    const result = await run([], { cwd: cleanDir });
    expect(result.code).toBe(0);
    expect(result.stdout).toContain(`Report for ${cleanDir.split("/").pop()}`);
  });

  it("speaks Polish with --lang pl or a Polish locale", async () => {
    for (const result of [await run([vulnerableDir, "--lang", "pl"]), await run([vulnerableDir], { env: { LANG: "pl_PL.UTF-8" } })]) {
      expect(result.stdout).toContain("Problemy krytyczne");
      expect(result.stdout).toContain("Jak to naprawić");
      expect(result.stdout).toMatch(/Znaleziono \d+/);
    }
    expect((await run([vulnerableDir, "--lang", "en"], { env: { LANG: "pl_PL.UTF-8" } })).stdout).toContain("Critical problems");
  });

  it("uses colours only on a terminal, and never with --no-color or NO_COLOR", async () => {
    expect((await run([vulnerableDir], { isTTY: true })).stdout).toMatch(ANSI);
    expect((await run([vulnerableDir, "--no-color"], { isTTY: true })).stdout).not.toMatch(ANSI);
    expect((await run([vulnerableDir], { isTTY: true, env: { NO_COLOR: "1" } })).stdout).not.toMatch(ANSI);
    expect((await run([vulnerableDir], { env: { FORCE_COLOR: "1" } })).stdout).toMatch(ANSI);
  });

  it("prints only the summary with --quiet", async () => {
    const result = await run([vulnerableDir, "--quiet"]);
    expect(result.code).toBe(1);
    expect(result.stdout.trim().split("\n")).toHaveLength(1);
    expect(result.stdout).toMatch(/^✖ Found/);
  });

  it("prints only the summary with --quiet in every format, also with --out", async () => {
    for (const format of ["text", "markdown", "html", "json", "sarif"]) {
      const result = await run([vulnerableDir, "--quiet", "--format", format]);
      expect(result.code, format).toBe(1);
      expect(result.stdout, format).toMatch(/^✖ Found \d+ critical[^\n]*\n$/);
    }
    const out = join(tempDir(), "report.json");
    const saved = await run([vulnerableDir, "--quiet", "--format", "json", "--out", out]);
    expect(saved.stdout).toMatch(/^✖ Found \d+ critical[^\n]*\n$/);
    expect((JSON.parse(readFileSync(out, "utf8")) as { findings: unknown[] }).findings.length).toBeGreaterThan(0);
    // Without --quiet, --out also says where the report went.
    expect((await run([vulnerableDir, "--format", "json", "--out", out])).stdout).toContain("Report saved to");
  });

  it("follows --fail-on", async () => {
    expect((await run([vulnerableDir, "--fail-on", "none"])).code).toBe(0);
    expect((await run([vulnerableDir, "--fail-on", "warning"])).code).toBe(1);
    expect((await run([cleanDir, "--fail-on", "warning"])).code).toBe(0);
    // A project with only a warning: a Supabase secret key in server-only code.
    const warnOnly = writeProject(tempDir(), [
      { path: "supabase/functions/admin/index.ts", content: `const key = "${findSupabaseSecrets(sampleProject().map((f) => f.content).join("\n"))[0]!.value}";\n` },
    ]);
    const json = JSON.parse((await run([warnOnly, "--format", "json", "--fail-on", "none"])).stdout) as { summary: { critical: number; warning: number } };
    expect(json.summary).toEqual(expect.objectContaining({ critical: 0, warning: 1 }));
    expect((await run([warnOnly])).code).toBe(0);
    expect((await run([warnOnly, "--fail-on", "warning"])).code).toBe(1);
  });

  it("runs only the requested checks with --rules", async () => {
    const result = await run([vulnerableDir, "--rules", "supabase-secret-key", "--format", "json"]);
    const report = JSON.parse(result.stdout) as { rules: string[]; findings: { ruleId: string }[] };
    expect(report.rules).toEqual(["supabase-secret-key"]);
    expect(report.findings.every((f) => f.ruleId === "supabase-secret-key")).toBe(true);
    expect(report.findings.length).toBeGreaterThan(0);
  });

  it("scans a single file", async () => {
    const result = await run([join(vulnerableDir, "src/lib/supabaseAdmin.ts"), "--format", "json"]);
    const report = JSON.parse(result.stdout) as { summary: { filesScanned: number } };
    expect(report.summary.filesScanned).toBe(1);
  });
});

describe("formats", () => {
  it("json", async () => {
    const result = await run([vulnerableDir, "--format", "json"]);
    expect(result.code).toBe(1);
    const report = JSON.parse(result.stdout) as { schema: string; tool: { name: string; version: string }; findings: unknown[]; hadGitInfo: boolean };
    expect(report.schema).toBe("https://github.com/grhr0/shipbelt/schema/report-v1");
    expect(report.tool).toEqual({ name: "shipbelt", version: VERSION });
    expect(report.findings.length).toBeGreaterThan(0);
    expectNoSecrets(result.stdout);
  });

  it("sarif", async () => {
    const result = await run([vulnerableDir, "--format", "sarif"]);
    const log = JSON.parse(result.stdout) as { version: string; runs: { tool: { driver: { name: string } }; results: unknown[] }[] };
    expect(log.version).toBe("2.1.0");
    expect(log.runs[0]!.tool.driver.name).toBe("shipbelt");
    expect(log.runs[0]!.results.length).toBeGreaterThan(0);
    expectNoSecrets(result.stdout);
  });

  it("markdown", async () => {
    const result = await run([vulnerableDir, "--format", "markdown", "--lang", "pl"]);
    // The first line marks the file as a shipbelt report, so a later scan skips it.
    expect(result.stdout).toMatch(/^<!-- generated by shipbelt -->\n# Raport bezpieczeństwa shipbelt/);
    expect(result.stdout).toContain("## Problemy krytyczne");
    expectNoSecrets(result.stdout);
  });

  it("html", async () => {
    const result = await run([vulnerableDir, "--format", "html"]);
    expect(result.stdout.startsWith("<!doctype html>")).toBe(true);
    expect(result.stdout).toContain('role="tablist"');
    expectNoSecrets(result.stdout);
  });

  it("--out writes the report and prints a summary", async () => {
    const out = join(tempDir(), "reports", "shipbelt.html");
    const result = await run([vulnerableDir, "--format", "html", "--out", out]);
    expect(result.code).toBe(1);
    expect(readFileSync(out, "utf8").startsWith("<!doctype html>")).toBe(true);
    expect(result.stdout).toMatch(/^✖ Found/);
    expect(result.stdout).toContain("Report saved to");
    const text = join(tempDir(), "report.txt");
    await run([vulnerableDir, "--out", text], { isTTY: true });
    expect(readFileSync(text, "utf8")).not.toMatch(ANSI);
    expect(readFileSync(text, "utf8")).toContain("Critical problems");
  });
});

describe("saved reports", () => {
  it("are not scanned again: a report saved in the project doesn't change the next scan", async () => {
    const project = writeProject(tempDir(), sampleProject());
    const before = JSON.parse((await run([project, "--format", "json"])).stdout) as { findings: unknown[] };
    for (const [format, file] of [
      ["html", "shipbelt-report.html"],
      ["markdown", "shipbelt-report.md"],
      ["json", "shipbelt-report.json"],
      ["sarif", "shipbelt.sarif"],
      ["text", "shipbelt-report.txt"],
    ] as const) {
      expect((await run([project, "--format", format, "--out", file], { cwd: project })).code).toBe(1);
    }
    const after = JSON.parse((await run([project, "--format", "json"])).stdout) as { findings: unknown[] };
    expect(after.findings).toEqual(before.findings);
  });
});

describe("--demo", () => {
  it("scans the built-in sample app and exits with 0 unless --fail-on is given", async () => {
    const result = await run(["--demo"]);
    expect(result.code).toBe(0);
    expect(result.stdout).toContain("Report for tasknest (demo)");
    expect(result.stdout).toContain("Critical problems");
    expect(result.stderr).toContain("None of its keys is real");
    expect(result.stdout).toContain("shipbelt --demo --format html");
    expectNoSecrets(result.stdout + result.stderr);
    expect((await run(["--demo", "--fail-on", "critical"])).code).toBe(1);
  });

  it("works in Polish", async () => {
    const result = await run(["--demo", "--lang", "pl"]);
    expect(result.stdout).toContain("Raport dla: tasknest (demo)");
    expect(result.stderr).toContain("Żaden z jej kluczy nie jest prawdziwy");
  });

  it("shows commands that work as printed: through npx, with the language, never wrapped", async () => {
    const lines = (await run(["--demo", "--lang", "pl"], { columns: 40 })).stdout.split("\n");
    expect(lines).toContain("    npx shipbelt --demo --lang pl");
    expect(lines).toContain("    npx shipbelt --demo --lang pl --format html --out raport-shipbelt.html");
    const spaced = writeProject(tempDir(), cleanSampleProject());
    const folder = join(spaced, "my app");
    writeProject(folder, sampleProject());
    const text = (await run(["my app"], { cwd: spaced, columns: 40 })).stdout.split("\n");
    expect(text).toContain('    npx shipbelt "my app"');
  });
});

describe("usage", () => {
  it("--help in both languages", async () => {
    const en = await run(["--help"]);
    expect(en.code).toBe(0);
    expect(en.stdout).toContain("Usage");
    expect(en.stdout).toContain("--fail-on");
    const pl = await run(["--help", "--lang", "pl"]);
    expect(pl.stdout).toContain("Użycie");
    expect((await run(["-h"], { env: { LANG: "pl_PL.UTF-8" } })).stdout).toContain("Użycie");
    // Exit code 2 also means a missing folder or a crash, not only a wrong option.
    expect(en.stdout.replace(/\s+/g, " ")).toContain("2 the check could not run (bad option, missing or unreadable folder, unwritable --out or an internal error)");
    expect(pl.stdout.replace(/\s+/g, " ")).toContain("2 sprawdzenie się nie odbyło (błędna opcja, brak folderu lub brak dostępu do niego, nie da się zapisać --out");
    expect(en.stdout).toContain("--list-rules          List the checks, with what each looks for, and exit");
    expect(en.stdout).toContain("or a single file");
  });

  it("--version matches the package", async () => {
    const result = await run(["--version"]);
    expect(result.stdout.trim()).toBe(VERSION);
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version: string };
    expect(pkg.version).toBe(VERSION);
  });

  it("--list-rules", async () => {
    const text = await run(["--list-rules"]);
    expect(text.code).toBe(0);
    const width = Math.max(...RULES.map((rule) => rule.id.length));
    for (const rule of RULES) {
      const { title, description } = ruleSummary(rule, "en");
      // Most checks report critical or warning depending on where the problem is: no severity column, one label per check would be wrong.
      expect(text.stdout).toContain(`${rule.id.padEnd(width)}  ${title}\n`);
      expect(title).not.toMatch(/critical|warning/i);
      // The variant-neutral description follows, wrapped and indented under the title.
      expect(text.stdout.replace(/\s+/g, " ")).toContain(description.replace(/\s+/g, " "));
    }
    // Descriptions are wrapped to the terminal (80 columns when it is unknown).
    expect(text.stdout.split("\n").filter((line) => line.startsWith(" ")).every((line) => line.length <= 80)).toBe(true);
    for (const lang of ["en", "pl"] as const) {
      const json = JSON.parse((await run(["--list-rules", "--format", "json", "--lang", lang])).stdout) as { id: string; title: string; description: string }[];
      expect(json.map((r) => r.id)).toEqual(RULES.map((r) => r.id));
      expect(json).toEqual(RULES.map((rule) => ({ id: rule.id, ...ruleSummary(rule, lang) })));
      for (const r of json) {
        expect(r.description.length, r.id).toBeGreaterThan(40);
        expect(r.title + r.description, r.id).not.toMatch(/\{\w+\}/);
      }
    }
  });

  it.each([
    [["--format", "pdf"], "--format"],
    [["--lang", "de"], "--lang"],
    [["--fail-on", "high"], "--fail-on"],
    [["--wat"], "Unknown option"],
    [["--out"], "needs a value"],
    [["a", "b"], "Only one folder"],
    [["--demo", "."], "--demo"],
    [["--rules", "no-such-rule"], "Unknown check: no-such-rule"],
    [["/definitely/not/here"], "Can't find"],
  ])("exits with 2 and explains: %j", async (argv, message) => {
    const result = await run(argv, { cwd: cleanDir });
    expect(result.code).toBe(2);
    expect(result.stderr).toContain(message);
    expect(result.stdout).toBe("");
  });

  it("explains when the report can't be written", async () => {
    const blocker = join(tempDir(), "file");
    writeFileSync(blocker, "x");
    const result = await run([cleanDir, "--out", join(blocker, "report.html")]);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("Can't write the report");
  });

  it("refuses to write the report through a symbolic link", async () => {
    const dir = tempDir();
    const victim = join(dir, "victim.txt");
    writeFileSync(victim, "keep me\n");
    symlinkSync(victim, join(dir, "shipbelt-report.html"));
    const result = await run([cleanDir, "--format", "html", "--out", "shipbelt-report.html"], { cwd: dir });
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("symbolic link");
    expect(readFileSync(victim, "utf8")).toBe("keep me\n");
  });

  it("explains usage errors in Polish", async () => {
    const result = await run(["--format", "pdf", "--lang", "pl"]);
    expect(result.code).toBe(2);
    expect(result.stderr).toContain("musi być jednym z");
    expect(result.stderr).toContain("shipbelt --help");
  });
});

describe("--write-sample", () => {
  it("writes the sample projects for CI and refuses to overwrite a folder", async () => {
    const base = tempDir();
    expect((await run(["--write-sample", "tasknest"], { cwd: base })).code).toBe(0);
    expect((await run(["--write-clean-sample", "clean"], { cwd: base })).code).toBe(0);
    expect(existsSync(join(base, "tasknest/src/lib/supabaseAdmin.ts"))).toBe(true);
    expect((await run([join(base, "tasknest"), "--quiet"])).code).toBe(1);
    expect((await run([join(base, "clean"), "--quiet"])).code).toBe(0);
    const again = await run(["--write-sample", "tasknest"], { cwd: base });
    expect(again.code).toBe(2);
    expect(again.stderr).toContain("not empty");
  });
});

describe("walk", () => {
  const dir = tempDir();
  writeProject(dir, [
    { path: "src/a.ts", content: "export const a = 1;\n" },
    { path: "node_modules/pkg/index.js", content: "x" },
    { path: "deep/node_modules/pkg/index.js", content: "x" },
    { path: ".git/config", content: "x" },
    { path: ".next/static/chunks/app.js", content: "x" },
    { path: ".next/cache/data.json", content: "x" },
    { path: ".next/server/page.js", content: "x" },
    { path: "dist/assets/index.js", content: "x" },
    { path: "images/logo.png", content: "x" },
    { path: "package-lock.json", content: "{}" },
    { path: "data/blob.txt", content: "abc\u0000def" },
  ]);
  writeFileSync(join(dir, "big.js"), "x".repeat(5 * 1024 * 1024 + 1));
  symlinkSync(join(dir, "src"), join(dir, "linked"));

  it("reads scannable files with relative forward-slash paths", () => {
    const result = walk(dir);
    expect(result.files.map((f) => f.path).sort()).toEqual([".next/static/chunks/app.js", "dist/assets/index.js", "src/a.ts"]);
    // Binary files are left out silently; a file that is too large is named, because it could hold code.
    expect(result.unread).toEqual([{ path: "big.js", reason: "too-large" }]);
    expect(result.truncated).toBe(false);
  });

  it("names files it couldn't check in every report, without changing the exit code", async () => {
    const project = writeProject(tempDir(), cleanSampleProject());
    writeFileSync(join(project, "bundle.js"), "x".repeat(5 * 1024 * 1024 + 1));
    const text = await run([project]);
    expect(text.code).toBe(0);
    expect(text.stdout).toContain("bundle.js (over 5 MB)");
    expect(text.stdout.replace(/\s+/g, " ")).toMatch(/▲ No problems found in the files that were checked \(\d+ checks, \d+ files\)\. 1 file was not checked/);
    const pl = await run([project, "--quiet", "--lang", "pl"]);
    expect(pl.stdout).toContain("Nie sprawdzono 1 pliku");
    const json = JSON.parse((await run([project, "--format", "json"])).stdout) as { notChecked: unknown };
    expect(json.notChecked).toEqual([{ path: "bundle.js", reason: "too-large" }]);
    const sarif = JSON.parse((await run([project, "--format", "sarif"])).stdout) as {
      runs: { invocations: { toolExecutionNotifications: { message: { text: string } }[] }[] }[];
    };
    expect(sarif.runs[0]!.invocations[0]!.toolExecutionNotifications[0]!.message.text).toContain("bundle.js");
    for (const format of ["markdown", "html"]) expect((await run([project, "--format", format])).stdout).toContain("bundle.js");
    const single = await run([join(project, "bundle.js"), "--format", "json"]);
    expect((JSON.parse(single.stdout) as { notChecked: unknown }).notChecked).toEqual([{ path: "bundle.js", reason: "too-large" }]);
  });

  it("stops at the file limit", () => {
    const result = walk(dir, 2);
    expect(result.files).toHaveLength(2);
    expect(result.truncated).toBe(true);
  });

  it("doesn't name files that .shipbeltignore excludes as not checked", async () => {
    const project = writeProject(tempDir(), [
      ...cleanSampleProject(),
      { path: ".shipbeltignore", content: "vendor/\n" },
      { path: "src/.shipbeltignore", content: "generated.js\n" },
    ]);
    mkdirSync(join(project, "vendor"));
    writeFileSync(join(project, "vendor/huge.js"), "x".repeat(5 * 1024 * 1024 + 1));
    writeFileSync(join(project, "src/generated.js"), "x".repeat(5 * 1024 * 1024 + 1));
    expect(walk(project).unread).toEqual([]);
    const text = await run([project, "--no-color"]);
    expect(text.stdout).not.toContain("Not checked");
    expect(text.stdout).toMatch(/✔ No problems found \(/);
    // A big file that isn't excluded is still named.
    writeFileSync(join(project, "bundle.js"), "x".repeat(5 * 1024 * 1024 + 1));
    expect(walk(project).unread).toEqual([{ path: "bundle.js", reason: "too-large" }]);
  });

  // Final review of round 2: excluded files don't use up the file limit of the rest.
  it("leaves out what .shipbeltignore excludes while walking, so it doesn't count toward the file limit", () => {
    const project = writeProject(tempDir(), [
      { path: ".shipbeltignore", content: "aaa/\n*.gen.ts\n" },
      ...["aaa/1.ts", "aaa/2.ts", "aaa/3.ts", "b.gen.ts", "c.gen.ts"].map((path) => ({ path, content: "x\n" })),
      { path: "src/.shipbeltignore", content: "!keep.gen.ts\nold/\n" },
      { path: "src/keep.gen.ts", content: "x\n" },
      { path: "src/old/a.ts", content: "x\n" },
      { path: "zzz/pay.ts", content: "x\n" },
    ]);
    const result = walk(project, 4);
    expect(result.files.map((f) => f.path).sort()).toEqual([".shipbeltignore", "src/.shipbeltignore", "src/keep.gen.ts", "zzz/pay.ts"]);
    expect(result.truncated).toBe(false);
  });

  it("fails when the folder itself can't be read, instead of reporting a clean scan of nothing", () => {
    // walk() can't read the root: it throws (main turns that into exit code 2, see cli-limits.test.ts).
    const file = join(tempDir(), "not-a-folder");
    writeFileSync(file, "x");
    expect(() => walk(file)).toThrow();
  });
});

describe.skipIf(process.platform === "win32" || process.getuid?.() === 0)("an unreadable folder", () => {
  it("exits with 2 and says it can't be read", async () => {
    const locked = writeProject(tempDir(), cleanSampleProject());
    chmodSync(locked, 0o000);
    try {
      const result = await run([locked]);
      expect(result.code).toBe(2);
      expect(result.stderr).toContain("Can't read");
      expect(result.stdout).toBe("");
    } finally {
      chmodSync(locked, 0o755);
    }
  });
});

describe("a single file outside git", () => {
  it("uses the .gitignore next to it and in the folders above it", async () => {
    const project = writeProject(tempDir(), [
      { path: "package.json", content: "{}\n" },
      { path: ".gitignore", content: ".env\n" },
      { path: ".env", content: envWithSecrets() },
      { path: "apps/api/.env.local", content: envWithSecrets() },
      { path: "other/.env", content: envWithSecrets() },
      { path: "other/sub/.gitignore", content: "*.log\n" },
      { path: "other/sub/.env", content: envWithSecrets() },
    ]);
    writeFileSync(join(project, "apps/api/.gitignore"), ".env.local\n");
    // The .gitignore next to the file: ignored (git may still have it, so only the "check it was never committed" warning).
    expect(await envFindings([join(project, ".env")])).toEqual([expect.objectContaining({ variant: "ignored-unknown" })]);
    expect(await envFindings([".env"], project)).toEqual([expect.objectContaining({ variant: "ignored-unknown" })]);
    expect(await envFindings([join(project, "apps/api/.env.local")])).toEqual([expect.objectContaining({ variant: "ignored-unknown" })]);
    // A .gitignore in a folder above, up to the folder shipbelt runs in.
    expect(await envFindings(["other/.env"], project)).toEqual([expect.objectContaining({ variant: "ignored-unknown" })]);
    expect(await envFindings(["other/sub/.env"], project)).toEqual([expect.objectContaining({ variant: "ignored-unknown" })]);
    // No rule covers it: still reported as not in .gitignore.
    expect(await envFindings([join(project, "other/.env")])).toEqual([expect.objectContaining({ variant: "not-ignored" })]);
  });
});

// Round 3: a folder scan reads the .gitignore files above the folder as a single-file scan does.
describe("a folder outside git", () => {
  it("uses the .gitignore files above the folder, up to the folder shipbelt runs in", async () => {
    const project = writeProject(tempDir(), [
      { path: ".gitignore", content: ".env.local\n" },
      { path: "app/package.json", content: "{}\n" },
      { path: "app/.env.local", content: envWithSecrets() },
      { path: "app/api/.gitignore", content: "!.env.local\n" },
      { path: "app/api/.env.local", content: envWithSecrets() },
      { path: "app/web/.env", content: envWithSecrets() },
    ]);
    const variants = async (argv: string[], cwd?: string) =>
      Object.fromEntries((await envFindings(argv, cwd)).map((f) => [f.file, f.variant]));
    expect(await variants(["app"], project)).toEqual({ ".env.local": "ignored-unknown", "api/.env.local": "not-ignored", "web/.env": "not-ignored" });
    // The same file scanned alone gets the same answer.
    expect(await envFindings(["app/.env.local"], project)).toEqual([expect.objectContaining({ variant: "ignored-unknown" })]);
    // Run from inside the folder: nothing above it is read.
    expect(await variants(["."], join(project, "app"))).toEqual({ ".env.local": "not-ignored", "api/.env.local": "not-ignored", "web/.env": "not-ignored" });
  });
});

describe.skipIf(!hasGit)("git", () => {
  const repo = tempDir();
  writeProject(repo, [
    { path: ".gitignore", content: "ignored/\n" },
    { path: "apps/web/src/a.ts", content: "export const a = 1;\n" },
    { path: "apps/web/.env", content: "SECRET=1\n" },
    { path: "ignored/sample/a.ts", content: "x\n" },
  ]);
  git(repo, "init", "-q");
  git(repo, "add", ".gitignore", "apps/web/src/a.ts");
  git(repo, "commit", "-q", "-m", "init");

  it("lists tracked files relative to the scanned folder", async () => {
    const root = await gitInfo(repo);
    expect(root?.prefix).toBe("");
    expect([...root!.tracked].sort()).toEqual([".gitignore", "apps/web/src/a.ts"]);
    const sub = await gitInfo(join(repo, "apps/web"));
    expect(sub?.prefix).toBe("apps/web/");
    expect([...sub!.tracked]).toEqual(["src/a.ts"]);
  });

  it("has no git information outside a repository or in an ignored folder", async () => {
    expect(await gitInfo(tempDir())).toBeNull();
    expect(await gitInfo(join(repo, "ignored/sample"))).toBeNull();
  });

  it("passes git information to the scan and repository-relative paths to SARIF", async () => {
    writeProject(repo, sampleProject().map((f) => ({ ...f, path: `apps/shop/${f.path}` })));
    git(repo, "add", "apps/shop");
    git(repo, "commit", "-q", "-m", "shop");
    const json = JSON.parse((await run([join(repo, "apps/shop"), "--format", "json"])).stdout) as { hadGitInfo: boolean };
    expect(json.hadGitInfo).toBe(true);
    const sarif = JSON.parse((await run(["apps/shop", "--format", "sarif"], { cwd: repo })).stdout) as {
      runs: { results: { locations: { physicalLocation: { artifactLocation: { uri: string } } }[] }[] }[];
    };
    const uris = sarif.runs[0]!.results.map((r) => r.locations[0]!.physicalLocation.artifactLocation.uri);
    expect(uris.length).toBeGreaterThan(0);
    expect(uris.every((uri) => uri.startsWith("apps/shop/"))).toBe(true);
    const noGit = JSON.parse((await run([vulnerableDir, "--format", "json"])).stdout) as { hadGitInfo: boolean };
    expect(noGit.hadGitInfo).toBe(false);
  });
});

/** An .env file with secrets, built at run time (no key-shaped text in the repository). */
function envWithSecrets(): string {
  const fake = createFake(7);
  return `OPENAI_API_KEY=${fake.openai()}\nSTRIPE_SECRET_KEY=${fake.stripe()}\n`;
}

interface EnvFinding {
  ruleId: string;
  file: string;
  severity: string;
  variant?: string;
}

async function envFindings(argv: string[], cwd?: string): Promise<EnvFinding[]> {
  const result = await run([...argv, "--format", "json", "--fail-on", "none"], cwd ? { cwd } : {});
  return (JSON.parse(result.stdout) as { findings: EnvFinding[] }).findings.filter((f) => f.ruleId === "env-file-exposed");
}

describe.skipIf(!hasGit)("git ignore rules", () => {
  const repo = tempDir();
  writeProject(repo, [
    { path: ".gitignore", content: ".env*\n!.env.example\n" },
    { path: "apps/web/src/a.ts", content: "export const a = 1;\n" },
    { path: "apps/web/.env", content: envWithSecrets() },
    { path: "apps/web/.env.local", content: envWithSecrets() },
    { path: "excluded/.env", content: envWithSecrets() },
  ]);
  writeFileSync(join(repo, "excluded/.gitignore"), "");
  git(repo, "init", "-q");
  writeFileSync(join(repo, ".git/info/exclude"), "excluded/.env\n");
  git(repo, "add", ".gitignore", "apps/web/src/a.ts");
  git(repo, "commit", "-q", "-m", "init");

  it("a subfolder scan knows about the .gitignore in the folders above it", async () => {
    const info = await gitInfo(join(repo, "apps/web"));
    expect([...info!.ignored].sort()).toEqual([".env", ".env.local"]);
    expect(await envFindings([join(repo, "apps/web")])).toEqual([]);
    expect(await envFindings(["."], join(repo, "apps/web"))).toEqual([]);
  });

  it("a single-file scan asks git about that file", async () => {
    expect(await envFindings([join(repo, "apps/web/.env.local")])).toEqual([]);
    expect(await envFindings([".env"], join(repo, "apps/web"))).toEqual([]);
    const file = await gitFileInfo(join(repo, "apps/web/.env.local"));
    expect(file).toEqual({ tracked: new Set(), ignored: new Set([".env.local"]), prefix: "apps/web/" });
    const committed = await gitFileInfo(join(repo, "apps/web/src/a.ts"));
    expect(committed).toEqual({ tracked: new Set(["a.ts"]), ignored: new Set(), prefix: "apps/web/src/" });
  });

  it("passes every ignore rule git uses, .git/info/exclude included", async () => {
    const info = await gitInfo(join(repo, "excluded"));
    expect([...info!.ignored]).toEqual([".env"]);
  });

  it("still reports an .env file that is committed, also inside a git submodule", async () => {
    const lib = tempDir();
    writeProject(lib, [{ path: ".env", content: envWithSecrets() }]);
    git(lib, "init", "-q");
    git(lib, "add", "-f", ".env");
    git(lib, "commit", "-q", "-m", "lib");
    const app = tempDir();
    writeProject(app, [{ path: "src/a.ts", content: "export const a = 1;\n" }]);
    git(app, "init", "-q");
    git(app, "add", "src/a.ts");
    git(app, "-c", "protocol.file.allow=always", "submodule", "add", "-q", lib, "vendor/lib");
    git(app, "commit", "-q", "-m", "app");
    const info = await gitInfo(app);
    expect(info!.tracked.has("vendor/lib/.env")).toBe(true);
    const findings = await envFindings([app]);
    expect(findings).toEqual([expect.objectContaining({ file: "vendor/lib/.env", severity: "critical", variant: "tracked" })]);
  });
});

describe.skipIf(!hasGit || process.platform === "win32")("finding git", () => {
  const realGit = execFileSync("sh", ["-c", "command -v git"], { encoding: "utf8" }).trim();
  const gitDir = dirname(realpathSync(realGit));

  /** A project that ships its own "git": running it would leave a marker file. */
  function trap(): { project: string; marker: string; bins: string[] } {
    const project = writeProject(tempDir(), [{ path: "src/a.ts", content: "export const a = 1;\n" }]);
    const marker = join(project, "pwned");
    const bins = [join(project, "node_modules/.bin"), join(project, "tools"), join(tempDir(), "node_modules/.bin")];
    for (const bin of bins) {
      mkdirSync(bin, { recursive: true });
      writeFileSync(join(bin, "git"), `#!/bin/sh\ntouch "${marker}"\nexit 1\n`);
      chmodSync(join(bin, "git"), 0o755);
    }
    return { project, marker, bins };
  }

  it("never runs a git program from the scanned folder, node_modules or a relative PATH entry", async () => {
    const { project, marker, bins } = trap();
    const path = [...bins, ".", "tools", gitDir].join(":");
    expect(trustedGit([project], path)).toBe(join(gitDir, "git"));
    expect(trustedGit([project], bins.join(":"))).toBeNull();
    git(project, "init", "-q");
    expect(await gitInfo(project, { path })).not.toBeNull();
    // A single file: its folder is src/, but the repository around it is the project.
    expect(await gitFileInfo(join(project, "src/a.ts"), { path })).not.toBeNull();
    expect((await run(["src/a.ts"], { cwd: project, env: { PATH: path } })).code).toBe(0);
    expect(existsSync(marker)).toBe(false);
  });

  it("still uses the system git when shipbelt runs from / or from a folder above git's own folder", async () => {
    const repo = writeProject(tempDir(), [
      { path: ".env", content: envWithSecrets() },
      { path: "package.json", content: "{}\n" },
    ]);
    git(repo, "init", "-q");
    git(repo, "add", "-f", ".env", "package.json");
    git(repo, "commit", "-q", "-m", "init");
    for (const cwd of ["/", dirname(gitDir), repo]) {
      const result = await run([repo, "--format", "json"], { cwd, env: { PATH: gitDir } });
      expect(result.code, cwd).toBe(1);
      const report = JSON.parse(result.stdout) as { hadGitInfo: boolean; findings: EnvFinding[] };
      expect(report.hadGitInfo, cwd).toBe(true);
      expect(report.findings.filter((f) => f.ruleId === "env-file-exposed"), cwd).toEqual([
        expect.objectContaining({ severity: "critical", variant: "tracked" }),
      ]);
    }
  });

  it("runs no git program outside a repository", async () => {
    const project = writeProject(tempDir(), [{ path: "src/a.ts", content: "export const a = 1;\n" }]);
    const tools = tempDir();
    const marker = join(tools, "ran");
    writeFileSync(join(tools, "git"), `#!/bin/sh\ntouch "${marker}"\nexit 1\n`);
    chmodSync(join(tools, "git"), 0o755);
    expect(await gitInfo(project, { path: tools })).toBeNull();
    expect(await gitFileInfo(join(project, "src/a.ts"), { path: tools })).toBeNull();
    expect(existsSync(marker)).toBe(false);
  });
});
