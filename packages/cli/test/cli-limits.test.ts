import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it, vi } from "vitest";
import { cleanSampleProject, createFake } from "@shipbelt/core";
import { main } from "../src/main.js";

/**
 * The walker with a tiny file limit, so a scan cut off at the limit can be tested without
 * writing 20,000 files; or one that can't read the folder (as root, chmod can't do that).
 */
const walker = vi.hoisted(() => ({ mode: "limit" as "limit" | "unreadable" }));
vi.mock(import("../src/walk.js"), async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    walk: (root: string) => {
      if (walker.mode === "unreadable") {
        throw Object.assign(new Error(`EACCES: permission denied, scandir '${root}'`), { code: "EACCES" });
      }
      return actual.walk(root, 3);
    },
  };
});

const temps: string[] = [];
afterAll(() => {
  for (const dir of temps) rmSync(dir, { recursive: true, force: true });
});

async function run(argv: string[]) {
  let stdout = "";
  let stderr = "";
  const code = await main(argv, { stdout: (t) => (stdout += t), stderr: (t) => (stderr += t), cwd: process.cwd(), env: {}, isTTY: false });
  return { code, stdout, stderr };
}

/** A clean project, then (alphabetically after the limit) a file with a fake live Stripe key that is never read. */
function bigProject(): string {
  const dir = mkdtempSync(join(tmpdir(), "shipbelt-limit-"));
  temps.push(dir);
  const files = [
    ...cleanSampleProject().slice(0, 3),
    { path: "zzz/pay.ts", content: `export const key = "${createFake(5).stripe()}";\n` },
  ];
  for (const file of files) {
    mkdirSync(dirname(join(dir, file.path)), { recursive: true });
    writeFileSync(join(dir, file.path), file.content);
  }
  return dir;
}

describe("a scan cut off at the file limit", () => {
  const project = bigProject();

  it("never looks clean: text summary and --quiet", async () => {
    walker.mode = "limit";
    const text = await run([project]);
    expect(text.code).toBe(0);
    expect(text.stderr).toContain("Stopped reading after");
    expect(text.stdout).not.toContain("✔");
    const flat = text.stdout.replace(/\s+/g, " ");
    expect(flat).toMatch(/▲ No problems found in the files that were checked \(\d+ checks, 3 files\)\. The project is too big, so shipbelt stopped reading early and didn't check the rest\./);
    expect(flat).toContain("Not checked: The rest of the project (shipbelt stopped reading early because the project is too big).");
    const quiet = await run([project, "--quiet"]);
    expect(quiet.stdout).toMatch(/^▲ No problems found in the files that were checked .*stopped reading early/);
    const pl = await run([project, "--quiet", "--lang", "pl"]);
    expect(pl.stdout).toContain("Projekt jest za duży, więc shipbelt przerwał czytanie i reszty nie sprawdził.");
  });

  it("never looks clean: Markdown (the Action's job summary), HTML, JSON and SARIF", async () => {
    walker.mode = "limit";
    const markdown = (await run([project, "--format", "markdown"])).stdout;
    expect(markdown).toContain("🟡 **No problems found in the files that were checked");
    expect(markdown).not.toContain("🟢");
    expect(markdown).toContain("- The rest of the project");
    const html = (await run([project, "--format", "html"])).stdout;
    expect(html).toContain('<div class="summary warning">');
    expect(html).toContain("The rest of the project");
    const json = JSON.parse((await run([project, "--format", "json"])).stdout) as { truncated?: boolean; summary: { filesScanned: number } };
    expect(json.truncated).toBe(true);
    expect(json.summary.filesScanned).toBe(3);
    const sarif = JSON.parse((await run([project, "--format", "sarif"])).stdout) as {
      runs: { invocations: { toolExecutionNotifications: { level: string; message: { text: string } }[] }[] }[];
    };
    expect(sarif.runs[0]!.invocations[0]!.toolExecutionNotifications).toEqual([
      expect.objectContaining({ level: "warning", message: { text: expect.stringContaining("The rest of the project") } }),
    ]);
  });
});

describe("a folder that can't be read", () => {
  it("exits with 2 and says so, instead of a clean scan of 0 files", async () => {
    walker.mode = "unreadable";
    const dir = mkdtempSync(join(tmpdir(), "shipbelt-locked-"));
    temps.push(dir);
    const result = await run([dir]);
    expect(result.code).toBe(2);
    expect(result.stderr).toMatch(/^shipbelt: Can't read .*EACCES/);
    expect(result.stdout).toBe("");
    const pl = await run([dir, "--lang", "pl"]);
    expect(pl.stderr).toContain("Nie można odczytać");
  });
});
