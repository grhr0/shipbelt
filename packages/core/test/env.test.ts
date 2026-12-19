import { describe, expect, it } from "vitest";
import { looksSecretName, parseEnv, withoutPublicPrefix } from "../src/env.js";
import { fake } from "./helpers.js";

describe("parseEnv", () => {
  it("parses names, values, quotes, comments and export", () => {
    const content = `# comment\nA=1\nexport B="two words" # c\nC='x#y'\nD=plain # trailing\nE=\n`;
    const entries = parseEnv(content);
    expect(entries.map((e) => [e.name, e.value])).toEqual([
      ["A", "1"],
      ["B", "two words"],
      ["C", "x#y"],
      ["D", "plain"],
      ["E", ""],
    ]);
    const b = entries[1]!;
    expect(content.slice(b.index, b.index + b.value.length)).toBe("two words");
  });

  // fp-secrets-9: dotenv (used by Vite and Next.js) reads quoted values over several
  // lines, which is how private keys and service-account JSON are pasted.
  it("reads a quoted value over several lines, as dotenv does", () => {
    const pem = fake.privateKey();
    const content = `VITE_FIREBASE_PRIVATE_KEY="${pem}"\nVITE_APP_NAME=Tasks\n`;
    const entries = parseEnv(content);
    expect(entries.map((e) => e.name)).toEqual(["VITE_FIREBASE_PRIVATE_KEY", "VITE_APP_NAME"]);
    expect(entries[0]!.value).toBe(pem);
    expect(content.slice(entries[0]!.index, entries[0]!.index + pem.length)).toBe(pem);
    expect(entries[1]!.value).toBe("Tasks");
  });

  it("reads single-quoted JSON over several lines without taking its lines as variables", () => {
    const content = `GOOGLE_CREDENTIALS='{\n  "type": "service_account",\n  "x=1": "y"\n}'\nNEXT=ok\n`;
    const entries = parseEnv(content);
    expect(entries.map((e) => e.name)).toEqual(["GOOGLE_CREDENTIALS", "NEXT"]);
    expect(entries[0]!.value).toContain('"type": "service_account"');
  });

  it("keeps escaped quotes inside the value", () => {
    const entries = parseEnv(`A="say \\"hi\\" now"\nB=2\n`);
    expect(entries.map((e) => [e.name, e.value])).toEqual([
      ["A", 'say \\"hi\\" now'],
      ["B", "2"],
    ]);
  });

  // env-parser-bom-and-colon: dotenv reads both, so Vite and Next.js load such variables.
  it("reads the first line after a UTF-8 byte order mark", () => {
    const content = "\uFEFFOPENAI_API_KEY=sk-value\nAPP_NAME=demo\n";
    const entries = parseEnv(content);
    expect(entries.map((e) => [e.name, e.value])).toEqual([
      ["OPENAI_API_KEY", "sk-value"],
      ["APP_NAME", "demo"],
    ]);
    expect(entries[0]!.nameIndex).toBe(1);
    expect(content.slice(entries[0]!.index, entries[0]!.index + 8)).toBe("sk-value");
  });

  it("reads `NAME: value` lines, as dotenv does", () => {
    const content = `VITE_OPENAI_API_KEY: plain\nexport B:  "two words"\nC:no-space\nhttps://example.com\n`;
    const entries = parseEnv(content);
    expect(entries.map((e) => [e.name, e.value])).toEqual([
      ["VITE_OPENAI_API_KEY", "plain"],
      ["B", "two words"],
    ]);
    expect(content.slice(entries[0]!.index, entries[0]!.index + 5)).toBe("plain");
  });

  it("treats a quote that never closes as a plain value", () => {
    const entries = parseEnv(`A="open\nB=2\n`);
    expect(entries.map((e) => [e.name, e.value])).toEqual([
      ["A", '"open'],
      ["B", "2"],
    ]);
  });
});

describe("withoutPublicPrefix", () => {
  it.each([
    ["VITE_OPENAI_API_KEY", "OPENAI_API_KEY"],
    ["VITE_PUBLIC_STRIPE_KEY", "STRIPE_KEY"],
    ["OPENAI_API_KEY", "OPENAI_API_KEY"],
    ["VITE_", "VITE_"],
  ])("%s → %s", (name, expected) => {
    expect(withoutPublicPrefix(name)).toBe(expected);
  });
});

describe("looksSecretName", () => {
  it.each([
    ["VITE_OPENAI_API_KEY", true],
    ["NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY", true],
    ["VITE_STRIPE_SECRET_KEY", true],
    ["NEXT_PUBLIC_DATABASE_URL", true],
    ["VITE_SUPABASE_ANON_KEY", false],
    ["VITE_SUPABASE_PUBLISHABLE_KEY", false],
    ["NEXT_PUBLIC_FIREBASE_API_KEY", false],
    ["VITE_CLAUDE_MODEL", false],
    ["NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY", false],
    // Settings whose names only contain a credential word: whole words count, at the end.
    ["SECRETARY_EMAIL", false],
    ["VITE_PASSWORDLESS_LOGIN", false],
    ["VITE_OPENAI_MAX_TOKENS", false],
    ["OPENAI_TOKEN_LIMIT", false],
    ["KEYCLOAK_REALM", false],
    ["VITE_PASSWORD_MIN_LENGTH", false],
    ["AUTH_TOKEN_STORAGE_KEY", false],
    // Always secret, even for products whose keys are public by design.
    ["FIREBASE_PRIVATE_KEY", true],
    ["VITE_FIREBASE_PRIVATE_KEY", true],
    ["NEXT_PUBLIC_POSTHOG_SECRET_KEY", true],
    ["KEYCLOAK_CLIENT_SECRET", true],
    ["VITE_OPENAI_API_KEY_PROD", true],
    ["RESEND_API_KEY", true],
    ["DB_PASSWORD", true],
    ["VITE_ADMIN_PASSWORD_2", true],
    // Tokens of services whose tokens are never public.
    ["VITE_HF_TOKEN", true],
    ["VITE_HUGGINGFACE_API_KEY", true],
    ["NEXT_PUBLIC_GITHUB_TOKEN", true],
    ["VITE_TELEGRAM_BOT_TOKEN", true],
    ["VITE_GITHUB_CLIENT_ID", false],
    ["VITE_GITHUB_PUBLIC_KEY", false],
  ])("%s → %s", (name, expected) => {
    expect(looksSecretName(name)).toBe(expected);
  });
});
