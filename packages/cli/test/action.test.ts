import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

const ROOT = new URL("../../../", import.meta.url).pathname;

/** The script of the action's "Run shipbelt" step, as GitHub runs it. */
function scanScript(): string {
  const lines = readFileSync(join(ROOT, "action.yml"), "utf8").split("\n");
  const start = lines.findIndex((line) => line.trim() === "run: |");
  const end = lines.findIndex((line, i) => i > start && /^ {4}- /.test(line));
  return lines
    .slice(start + 1, end)
    .map((line) => line.slice(8))
    .join("\n");
}

const temps: string[] = [];
afterAll(() => {
  for (const dir of temps) rmSync(dir, { recursive: true, force: true });
});

function runAction(inputs: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "shipbelt-action-"));
  temps.push(dir);
  const script = join(dir, "run.sh");
  writeFileSync(script, scanScript());
  const output = join(dir, "output");
  writeFileSync(output, "");
  const result = spawnSync("bash", [script], {
    encoding: "utf8",
    env: {
      PATH: process.env.PATH,
      HOME: dir,
      SHIPBELT_PATH: ".",
      SHIPBELT_LANG: "en",
      SHIPBELT_FAIL_ON: "none",
      SHIPBELT_SARIF: "true",
      SHIPBELT_VERSION: "",
      SHIPBELT_ACTION_PATH: ROOT,
      ...inputs,
      RUNNER_TEMP: dir,
      GITHUB_OUTPUT: output,
      GITHUB_STEP_SUMMARY: join(dir, "summary"),
      // A registry that refuses every connection: the download must fail, fast.
      npm_config_registry: "http://127.0.0.1:9/",
      npm_config_fetch_retries: "0",
      npm_config_cache: join(dir, "npm-cache"),
    },
  });
  return { code: result.status, stdout: result.stdout, outputs: readFileSync(output, "utf8") };
}

describe.skipIf(process.platform === "win32")("GitHub Action", () => {
  it("says it couldn't run, not that it found problems, when shipbelt can't be downloaded", () => {
    const result = runAction({ SHIPBELT_VERSION: "9.9.9" });
    expect(result.code).toBe(2);
    expect(result.outputs).toBe("exit-code=2\n");
    expect(result.stdout).toContain("::error title=shipbelt::could not download shipbelt@9.9.9");
    expect(result.stdout).not.toContain("found problems");
  });

  it("downloads the CLI version it was released with by default", () => {
    const version = (JSON.parse(readFileSync(join(ROOT, "packages/cli/package.json"), "utf8")) as { version: string }).version;
    expect(runAction({}).stdout).toContain(`could not download shipbelt@${version}`);
  });

  it("rejects bad inputs with exit code 2", () => {
    const bad: Record<string, string>[] = [{ SHIPBELT_LANG: "de" }, { SHIPBELT_FAIL_ON: "high" }, { SHIPBELT_VERSION: "1; rm -rf /" }];
    for (const inputs of bad) {
      const result = runAction(inputs);
      expect(result.code).toBe(2);
      expect(result.outputs).toBe("exit-code=2\n");
    }
  });
});
