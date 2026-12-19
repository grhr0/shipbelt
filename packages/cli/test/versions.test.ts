import { readFileSync } from "node:fs";
import { VERSION } from "@shipbelt/core";
import { describe, expect, it } from "vitest";

const ROOT = new URL("../../../", import.meta.url);

type Json = Record<string, any>;

interface Manifests {
  core: Json;
  cli: Json;
  web: Json;
  lock: Json;
}

function readJson(path: string): Json {
  return JSON.parse(readFileSync(new URL(path, ROOT), "utf8")) as Json;
}

function manifests(): Manifests {
  return {
    core: readJson("packages/core/package.json"),
    cli: readJson("packages/cli/package.json"),
    web: readJson("apps/web/package.json"),
    lock: readJson("package-lock.json"),
  };
}

/**
 * Every place that holds shipbelt's version besides packages/core/src/version.ts. The
 * workspaces pin `@shipbelt/core` to an exact version: if a pin and the core's own version
 * differ, npm looks for @shipbelt/core on the registry, where it doesn't exist.
 */
function versionPlaces(m: Manifests): Record<string, unknown> {
  const lock = m.lock.packages ?? {};
  return {
    "packages/core/package.json version": m.core.version,
    "packages/cli/package.json version": m.cli.version,
    "apps/web/package.json version": m.web.version,
    "packages/cli/package.json devDependencies @shipbelt/core": m.cli.devDependencies?.["@shipbelt/core"],
    "apps/web/package.json dependencies @shipbelt/core": m.web.dependencies?.["@shipbelt/core"],
    "package-lock.json packages/core version": lock["packages/core"]?.version,
    "package-lock.json packages/cli version": lock["packages/cli"]?.version,
    "package-lock.json apps/web version": lock["apps/web"]?.version,
    "package-lock.json packages/cli @shipbelt/core": lock["packages/cli"]?.devDependencies?.["@shipbelt/core"],
    "package-lock.json apps/web @shipbelt/core": lock["apps/web"]?.dependencies?.["@shipbelt/core"],
  };
}

function mismatches(m: Manifests, version: string): string[] {
  return Object.entries(versionPlaces(m))
    .filter(([, value]) => value !== version)
    .map(([place]) => place);
}

describe("version numbers", () => {
  it("match VERSION (packages/core/src/version.ts) everywhere, @shipbelt/core pins and package-lock.json included", () => {
    expect(mismatches(manifests(), VERSION)).toEqual([]);
  });

  it("catch a release that bumps only the packages' own versions", () => {
    // What CONTRIBUTING used to describe: the three `version` fields, not the pins or the lock file.
    const m = structuredClone(manifests());
    for (const pkg of [m.core, m.cli, m.web]) pkg.version = "9.9.9";
    expect(mismatches(m, "9.9.9")).toEqual([
      "packages/cli/package.json devDependencies @shipbelt/core",
      "apps/web/package.json dependencies @shipbelt/core",
      "package-lock.json packages/core version",
      "package-lock.json packages/cli version",
      "package-lock.json apps/web version",
      "package-lock.json packages/cli @shipbelt/core",
      "package-lock.json apps/web @shipbelt/core",
    ]);
  });

  it("are all listed in CONTRIBUTING's release steps", () => {
    const contributing = readFileSync(new URL("CONTRIBUTING.md", ROOT), "utf8");
    const releasing = contributing.slice(contributing.indexOf("## Releasing"));
    for (const file of ["packages/core/package.json", "packages/cli/package.json", "apps/web/package.json", "packages/core/src/version.ts", "package-lock.json"]) {
      expect(releasing, file).toContain(`\`${file}\``);
    }
    expect(releasing).toContain("`@shipbelt/core`");
  });
});
