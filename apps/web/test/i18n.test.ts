import { RULES } from "@shipbelt/core";
import { describe, expect, it } from "vitest";
import { actionSnippet, APP } from "../src/i18n";

describe("web texts", () => {
  it("describe every check the engine runs, in the engine's order", () => {
    expect(Object.keys(APP.checks.items)).toEqual(RULES.map((rule) => rule.id));
  });

  it("don't promise that the CLI checks more files than the page: it has the same limit", () => {
    expect(APP.results.truncated.en).not.toMatch(/npx shipbelt to check everything/i);
    expect(APP.results.truncated.pl).not.toMatch(/Uruchom npx shipbelt, żeby sprawdzić wszystko/);
    expect(APP.results.truncated.en).toContain("smaller folder");
    expect(APP.results.truncated.pl).toContain("mniejszy folder");
  });

  it("give a GitHub Action snippet that also works in private repositories", () => {
    for (const lang of ["en", "pl"] as const) {
      const snippet = actionSnippet(lang);
      expect(snippet).toContain("security-events: write");
      expect(snippet).toContain("actions: read");
      expect(snippet).toContain(`lang: ${lang}`);
    }
  });
});
