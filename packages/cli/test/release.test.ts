import { spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";

const ROOT = new URL("../../../", import.meta.url).pathname;
const workflow = readFileSync(join(ROOT, ".github/workflows/release.yml"), "utf8");

/** The `run: |` script of the step named `name`, as GitHub runs it (indentation removed). */
function stepScript(name: string): string {
  const lines = workflow.split("\n");
  const start = lines.findIndex((line) => line.trim() === `- name: ${name}`);
  const run = lines.findIndex((line, i) => i > start && line.trim() === "run: |");
  const indent = lines[run]!.indexOf("run:") + 2;
  const body: string[] = [];
  for (const line of lines.slice(run + 1)) {
    if (line.trim() && line.length - line.trimStart().length < indent) break;
    body.push(line.slice(indent));
  }
  return body.join("\n");
}

const temps: string[] = [];
afterAll(() => {
  for (const dir of temps) rmSync(dir, { recursive: true, force: true });
});

describe("the npm package", () => {
  it("is built whenever it is packed or published (a fresh checkout has no dist/)", () => {
    const pkg = JSON.parse(readFileSync(join(ROOT, "packages/cli/package.json"), "utf8")) as { scripts: Record<string, string>; bin: Record<string, string>; files: string[] };
    expect(pkg.scripts.prepack).toBe("npm run build");
    expect(pkg.scripts.build).toBe("tsup");
    expect(pkg.bin.shipbelt).toBe("./dist/cli.js");
    expect(pkg.files).toEqual(["dist"]);
  });
});

describe("the release workflow", () => {
  it("creates the pack destination before npm pack (npm doesn't) and checks the package holds the CLI", () => {
    const pack = stepScript("Pack the CLI (its prepack script builds it) and check the package");
    const mkdir = pack.indexOf('mkdir -p "$RUNNER_TEMP/package"');
    expect(mkdir).toBeGreaterThanOrEqual(0);
    expect(mkdir).toBeLessThan(pack.indexOf('npm pack --workspace packages/cli --pack-destination "$RUNNER_TEMP/package"'));
    expect(pack).toContain("grep -qx 'package/dist/cli.js'");
    expect(pack).toContain('dist/cli.js" --version');
  });

  it.skipIf(process.platform === "win32")("publishes pre-releases with the next dist-tag and everything else as latest", () => {
    const dir = mkdtempSync(join(tmpdir(), "shipbelt-release-"));
    temps.push(dir);
    // A stand-in npm: the version isn't on npm yet, and publish only prints its arguments.
    writeFileSync(join(dir, "npm"), '#!/bin/sh\nif [ "$1" = view ]; then exit 1; fi\necho "npm $*"\n');
    chmodSync(join(dir, "npm"), 0o755);
    writeFileSync(join(dir, "publish.sh"), stepScript("Publish to npm"));
    const publish = (version: string, prerelease: string) => {
      const result = spawnSync("bash", ["-e", join(dir, "publish.sh")], {
        encoding: "utf8",
        env: { PATH: `${dir}:${process.env.PATH}`, RUNNER_TEMP: "/rt", VERSION: version, PRERELEASE: prerelease },
      });
      expect(result.status).toBe(0);
      return result.stdout.trim();
    };
    expect(publish("0.2.0", "false")).toBe("npm publish /rt/package/shipbelt-0.2.0.tgz --access public --tag latest");
    expect(publish("0.2.0-beta.1", "false")).toContain("--tag next");
    expect(publish("0.2.0", "true")).toContain("--tag next");
    // The major tag (`@v0`) doesn't move for either kind of pre-release.
    expect(workflow).toContain("if: ${{ !github.event.release.prerelease && !contains(needs.build.outputs.version, '-') }}");
  });
});
