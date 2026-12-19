import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ignoreMatcher } from "../src/ignore-files.js";
import { createFake } from "../src/sample/fake.js";
import { scan } from "../src/scan.js";

describe("one ignore matcher for the scan, the CLI and the web app", () => {
  it("scan.ts uses the shared ignoreMatcher instead of a copy of its own", () => {
    // Two copies of the git-like matching could drift apart: the CLI and the web app would
    // then list a file as "not checked" that the scan itself leaves out, or the other way round.
    const source = readFileSync(new URL("../src/scan.ts", import.meta.url), "utf8");
    expect(source).toMatch(/import \{ ignoreMatcher \} from "\.\/ignore-files\.js";/);
    expect(source).not.toMatch(/function ignoreMatcher\b/);
    expect(source).not.toMatch(/from "ignore"/);
  });

  it("judges .env files without git information by the same .gitignore rules", () => {
    const fake = createFake(11);
    const gitignores = [
      { path: ".gitignore", content: ".env*\n!.env.shared\n" },
      { path: "apps/web/.gitignore", content: "!.env.local\n" },
    ];
    const ignored = ignoreMatcher(gitignores, ".gitignore");
    const paths = [".env", ".env.shared", "apps/web/.env.local", "apps/web/.env", "apps/api/.env.production"];
    for (const path of paths) {
      const result = scan([...gitignores, { path, content: `SESSION_SECRET=${fake.random(32)}\n` }]);
      const notIgnored = result.findings.some((f) => f.ruleId === "env-file-exposed" && f.variant === "not-ignored");
      expect(notIgnored, path).toBe(!ignored(path));
    }
    // Both answers occur, so the comparison above means something.
    expect(paths.map((path) => ignored(path))).toEqual([true, false, false, true, true]);
  });
});
