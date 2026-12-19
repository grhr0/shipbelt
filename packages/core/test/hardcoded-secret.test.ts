import { describe, expect, it } from "vitest";
import { hardcodedSecret } from "../src/rules/hardcoded-secret.js";
import { scan } from "../src/scan.js";
import { createFake, k } from "../src/sample/fake.js";
import { files as sampleFiles } from "../src/sample/files/hardcoded-secret.js";
import { cleanSampleProject, sampleProject } from "../src/sample/index.js";
import { resolveFinding } from "../src/text.js";
import type { Finding, SourceFile } from "../src/types.js";
import { fake, findingsOf, NEXT_PKG, VITE_PKG } from "./helpers.js";

const RULE = "hardcoded-secret";

/** Every field of a finding's output that could leak the raw value. */
function visible(f: Finding): string {
  return [f.excerpt, f.secret ?? "", ...Object.values(f.vars)].join("\n");
}

/** True when any 10 characters in a row of the key's random part appear in the text. */
function leaks(text: string, key: string): boolean {
  const body = key.replace(/^[A-Za-z]+[-_][a-z]*[-_]?/, "");
  for (let i = 0; i + 10 <= body.length; i++) if (text.includes(body.slice(i, i + 10))) return true;
  return false;
}

describe("hardcoded-secret: detections", () => {
  it("flags a Stripe live secret key in browser code of a Vite app", () => {
    const key = fake.stripe();
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "src/lib/payments.ts", content: `import Stripe from "stripe";\n\nconst stripe = new Stripe("${key}");\n` },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ ruleId: RULE, severity: "critical", file: "src/lib/payments.ts", line: 3, column: 28 });
    expect(findings[0]!.variant).toBeUndefined();
    expect(findings[0]!.vars).toMatchObject({ provider: "Stripe secret key", providerPl: "klucz sekretny Stripe", keyPrefix: "sk_live_", envName: "STRIPE_SECRET_KEY" });
    expect(findings[0]!.secret).toMatch(/^sk_live_.{4}….{4}$/);
    expect(leaks(visible(findings[0]!), key)).toBe(false);
  });

  it("flags OpenAI, Anthropic, Groq, GitHub and AWS keys in browser code", () => {
    const content = [
      `const openai = "${fake.openai()}";`,
      `const anthropic = "${fake.anthropic()}";`,
      `const groq = "${fake.groq()}";`,
      `const gh = "${fake.github()}";`,
      `const aws = "${fake.aws()}";`,
    ].join("\n");
    const findings = findingsOf(RULE, [VITE_PKG, { path: "src/config.ts", content }]);
    expect(findings.map((f) => [f.line, f.vars.provider])).toEqual([
      [1, "OpenAI API key"],
      [2, "Anthropic API key"],
      [3, "Groq API key"],
      [4, "GitHub token"],
      [5, "AWS access key"],
    ]);
    expect(findings.every((f) => f.severity === "critical")).toBe(true);
  });

  it("flags a Gemini key used with the Gemini SDK", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "src/ai.ts", content: `import { GoogleGenAI } from "@google/genai";\nconst ai = new GoogleGenAI({ apiKey: "${fake.gemini()}" });\n` },
    ]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.vars.provider).toBe("Google Gemini API key");
  });

  it("flags keys in minified build output, masking every key on the line", () => {
    const openai = fake.openai();
    const stripe = fake.stripe();
    const bundle = `var a=1;const o=new OpenAI({apiKey:"${openai}",dangerouslyAllowBrowser:!0}),s=Stripe("${stripe}");${"x".repeat(500)}`;
    const findings = findingsOf(RULE, [{ path: "dist/assets/index-3f9a.js", content: bundle }]);
    expect(findings.map((f) => f.vars.provider)).toEqual(["OpenAI API key", "Stripe secret key"]);
    for (const f of findings) {
      expect(f).toMatchObject({ severity: "critical", variant: "build" });
      expect(leaks(visible(f), openai)).toBe(false);
      expect(leaks(visible(f), stripe)).toBe(false);
      expect(f.excerpt.length).toBeLessThan(260);
    }
  });

  it("is critical with hedged wording when it can't tell where a file runs", () => {
    const findings = findingsOf(RULE, [NEXT_PKG, { path: "lib/stripe.ts", content: `export const stripe = new Stripe("${fake.stripe()}");\n` }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "source" });
  });

  it("treats build configs that can inline values into the bundle as 'source', not server code", () => {
    const findings = findingsOf(RULE, [
      NEXT_PKG,
      { path: "next.config.mjs", content: `export default { env: { OPENAI_KEY: "${fake.openai()}" } };\n` },
    ]);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "source" });
  });

  it("only warns about a key in server code", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "supabase/functions/checkout/index.ts", content: `const stripe = new Stripe("${fake.stripe()}");\n` },
      { path: "scripts/seed.py", content: `client = OpenAI(api_key="${fake.openai()}")\n` },
    ]);
    expect(findings).toHaveLength(2);
    for (const f of findings) expect(f).toMatchObject({ severity: "warning", variant: "server" });
  });

  it("only warns, with a hedged text, about a key in a test file", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "src/lib/payments.test.ts", content: `const key = "${fake.stripe()}";\n` },
      { path: "tests/e2e/checkout.spec.ts", content: `const key = "${fake.stripe()}";\n` },
    ]);
    expect(findings).toHaveLength(2);
    for (const f of findings) expect(f).toMatchObject({ severity: "warning", variant: "test" });
  });

  it("flags a service account private key in a JSON file without showing it", () => {
    const pem = fake.privateKey();
    const json = JSON.stringify({ type: "service_account", project_id: "tasknest", private_key: pem }, null, 2);
    const findings = findingsOf(RULE, [VITE_PKG, { path: "serviceAccountKey.json", content: json }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "source", line: 4 });
    expect(findings[0]!.vars.provider).toBe("private key");
    expect(leaks(visible(findings[0]!), pem.split("\n")[1]!)).toBe(false);
    expect(leaks(visible(findings[0]!), pem.split("\n")[2]!)).toBe(false);
  });

  it("skips git-ignored local files that don't reach the browser, but not browser code or tracked files", () => {
    const gitignore: SourceFile = { path: ".gitignore", content: "node_modules\ndist\n.dev.vars\nserviceAccountKey.json\nsrc/local-config.ts\n" };
    const files: SourceFile[] = [
      VITE_PKG,
      gitignore,
      { path: ".dev.vars", content: `OPENAI_API_KEY=${fake.openai()}\n` },
      { path: "serviceAccountKey.json", content: JSON.stringify({ private_key: fake.privateKey() }) },
      { path: "src/local-config.ts", content: `export const key = "${fake.openai()}";\n` },
    ];
    expect(findingsOf(RULE, files).map((f) => f.file)).toEqual(["src/local-config.ts"]);
    // A file committed before it was ignored is still in git.
    const tracked = new Set(["package.json", ".gitignore", "serviceAccountKey.json", "src/local-config.ts"]);
    expect(findingsOf(RULE, files, { gitTracked: tracked }).map((f) => f.file).sort()).toEqual(["serviceAccountKey.json", "src/local-config.ts"]);
  });

  it("respects shipbelt-ignore comments", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "src/a.ts", content: `const a = "${fake.stripe()}"; // shipbelt-ignore\n// shipbelt-ignore-next-line\nconst b = "${fake.openai()}";\n` },
    ]);
    expect(findings).toEqual([]);
  });

  // Round 3: on a line of 2,000 characters or more only a comment at its end counts.
  it("respects a shipbelt-ignore comment at the end of a long line, and only there", () => {
    const filler = "const x = 1;".repeat(180);
    const silenced = [
      `const a = "${fake.stripe()}"; ${filler} // shipbelt-ignore\r`,
      `const a = "${fake.stripe()}"; ${filler} /* shipbelt-ignore: public demo */`,
      `<p data-k="${fake.stripe()}">${filler}</p> <!-- shipbelt-ignore -->`,
    ];
    for (const line of silenced) expect(findingsOf(RULE, [VITE_PKG, { path: "src/a.ts", content: `${line}\n` }]), line.slice(-30)).toEqual([]);
    const docs = `const a = "${fake.stripe()}"; const help = "add // shipbelt-ignore to a line"; ${filler}`;
    expect(findingsOf(RULE, [VITE_PKG, { path: "src/a.ts", content: `${docs}\n` }])).toHaveLength(1);
  });
});

describe("hardcoded-secret: tests, mocks and stories", () => {
  it("only warns about keys in test setup, mocks, Cypress and Playwright files, and snapshots", () => {
    const paths = [
      "src/setupTests.ts",
      "src/mocks/handlers.ts",
      "src/components/Button.cy.tsx",
      "playwright/fixtures.ts",
      "vitest.setup.ts",
      "src/__snapshots__/x.ts.snap",
      "src/lib/stripe.e2e.ts",
      "src/test-utils.tsx",
    ];
    const findings = findingsOf(RULE, [VITE_PKG, ...paths.map((path) => ({ path, content: `const key = "${fake.stripe()}";\n` }))]);
    expect(findings.map((f) => f.file).sort()).toEqual([...paths].sort());
    for (const f of findings) expect(f, f.file).toMatchObject({ severity: "warning", variant: "test" });
  });

  it("treats Storybook stories as source code, not tests: Storybook sites are often published", () => {
    const findings = findingsOf(RULE, [VITE_PKG, { path: "src/stories/Pay.stories.tsx", content: `const key = "${fake.stripe()}";\n` }]);
    expect(findings).toMatchObject([{ severity: "critical", variant: "source" }]);
  });
});

describe("hardcoded-secret: masking what sits next to a key", () => {
  it("never shows the AWS secret access key written next to the key ID", () => {
    const secret = fake.random(40, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/");
    const content = `export const s3 = new S3Client({ region: "eu-central-1", credentials: { accessKeyId: "${fake.aws()}", secretAccessKey: "${secret}" } });\n`;
    const findings = findingsOf(RULE, [VITE_PKG, { path: "src/lib/s3.ts", content }]);
    expect(findings).toHaveLength(1);
    const text = visible(findings[0]!);
    for (let i = 0; i + 8 <= secret.length; i++) expect(text).not.toContain(secret.slice(i, i + 8));
  });

  it("never shows a Stripe webhook secret next to the reported key", () => {
    const whsec = k("whsec_", fake.random(32));
    const content = `export const stripe = new Stripe("${fake.stripe()}"); export const webhookSecret = "${whsec}";\n`;
    const findings = findingsOf(RULE, [VITE_PKG, { path: "src/lib/stripe.ts", content }]);
    expect(findings).toHaveLength(1);
    expect(leaks(visible(findings[0]!), whsec)).toBe(false);
  });
});

describe("hardcoded-secret: false-positive traps", () => {
  it("ignores Stripe publishable keys and test-mode secret keys", () => {
    const content = [
      `const stripe = loadStripe("${k("pk", "_live_", fake.random(99))}");`,
      `const test = new Stripe("${k("sk", "_test_", fake.random(99))}");`,
      `const pkTest = "${k("pk", "_test_", fake.random(99))}";`,
    ].join("\n");
    expect(findingsOf(RULE, [VITE_PKG, { path: "src/lib/stripe.ts", content }])).toEqual([]);
  });

  it("ignores placeholders and documentation examples", () => {
    const content = [
      `const a = "${k("sk", "_live_", "x".repeat(30))}";`,
      `const b = "${k("sk-", "proj-", "your-api-key-here-", "x".repeat(40))}";`,
      `const c = "${k("sk", "_live_", "YOURSECRETKEYGOESHEREPLEASE")}";`,
      `const d = "${k("AKIA", "IOSFODNN7", "EXAMPLE")}";`,
      `const e = "${k("sk-", "proj-", "a".repeat(50))}";`,
      `const f = "${k("sk", "_live_", "...")}";`,
      `const g = "${k("gh", "p_", "<your-token>")}";`,
    ].join("\n");
    expect(findingsOf(RULE, [VITE_PKG, { path: "src/config.ts", content }])).toEqual([]);
  });

  it("ignores a Firebase web config apiKey (public by design)", () => {
    const content = `import { initializeApp } from "firebase/app";

const firebaseConfig = {
  apiKey: "${fake.firebaseWebKey()}",
  authDomain: "tasknest-app.firebaseapp.com",
  projectId: "tasknest-app",
  storageBucket: "tasknest-app.firebasestorage.app",
  messagingSenderId: "123456789012",
  appId: "1:123456789012:web:abcdef0123456789",
};
export const app = initializeApp(firebaseConfig);
`;
    expect(findingsOf(RULE, [VITE_PKG, { path: "src/lib/firebase.ts", content }])).toEqual([]);
  });

  it("ignores a Firebase web config even next to Gemini code (Firebase AI Logic)", () => {
    const content = `import { initializeApp } from "firebase/app";
import { getAI, getGenerativeModel, GoogleAIBackend } from "firebase/ai";

const app = initializeApp({
  apiKey: "${fake.firebaseWebKey()}",
  authDomain: "gemini-notes.firebaseapp.com",
  projectId: "gemini-notes",
  appId: "1:123456789012:web:abcdef0123456789",
});
export const model = getGenerativeModel(getAI(app, { backend: new GoogleAIBackend() }), { model: "gemini-2.5-flash" });
`;
    expect(findingsOf(RULE, [VITE_PKG, { path: "src/lib/firebase.ts", content }])).toEqual([]);
  });

  it("still flags a Gemini key next to a Firebase config when its name or client says Gemini", () => {
    const f = createFake(66);
    const firebaseConfig = `export const firebaseConfig = {
  apiKey: "${f.firebaseWebKey()}",
  authDomain: "demo-app.firebaseapp.com",
  projectId: "demo-app",
  storageBucket: "demo-app.appspot.com",
  messagingSenderId: "123456789",
  appId: "1:123456789:web:abcdef"
};
`;
    const pkg = { path: "package.json", content: JSON.stringify({ dependencies: { react: "19", firebase: "11", "@google/genai": "1" }, devDependencies: { vite: "7" } }) };
    // The layout AI Studio and Firebase Studio apps use: both keys in one constants file.
    const named = findingsOf(RULE, [pkg, { path: "src/config.ts", content: `${firebaseConfig}\nexport const GEMINI_API_KEY = "${f.gemini()}";\n` }]);
    expect(named.map((x) => [x.severity, x.file, x.line, x.vars.provider])).toEqual([["critical", "src/config.ts", 10, "Google Gemini API key"]]);
    const client = findingsOf(RULE, [
      pkg,
      { path: "src/ai.ts", content: `${firebaseConfig}import { GoogleGenAI } from "@google/genai";\nexport const ai = new GoogleGenAI({ apiKey: "${f.gemini()}" });\n` },
    ]);
    expect(client.map((x) => [x.severity, x.line])).toEqual([["critical", 10]]);
    // One minified bundle with both: only the Gemini key is reported.
    const bundle = `var a=1;`.repeat(400) + firebaseConfig.replace(/\n\s*/g, "") + `const GEMINI_API_KEY="${f.gemini()}";const ai=new GoogleGenAI({apiKey:GEMINI_API_KEY});` + `var b=2;`.repeat(400) + "\n";
    const built = findingsOf(RULE, [pkg, { path: "dist/assets/index-abc.js", content: bundle }]);
    expect(built.map((x) => [x.severity, x.variant, x.vars.provider])).toEqual([["critical", "build", "Google Gemini API key"]]);
  });

  it("tells the Gemini key from the Firebase one in a minified bundle with mangled names", () => {
    const f = createFake(67);
    const pkg = { path: "package.json", content: JSON.stringify({ dependencies: { react: "19", firebase: "11", "@google/genai": "1" }, devDependencies: { vite: "7" } }) };
    const config = `const Fc={apiKey:"${f.firebaseWebKey()}",authDomain:"x.firebaseapp.com",projectId:"x",storageBucket:"x.appspot.com",appId:"1:1:web:1"};Ia(Fc);`;
    const pad = (s: string) => `var a=1;`.repeat(400) + s + `var b=2;`.repeat(400) + "\n";
    const scanBundle = (code: string) =>
      findingsOf(RULE, [pkg, { path: "dist/assets/index-abc.js", content: pad(config + code) }]).map((x) => [x.severity, x.variant, x.vars.provider]);
    const gemini = [["critical", "build", "Google Gemini API key"]];
    // The key as a client's argument, or in the client's own options object.
    expect(scanBundle(`const Gk=new Gx("${f.gemini()}");Gk.getGenerativeModel({model:"gemini-2.0-flash"});`)).toEqual(gemini);
    expect(scanBundle(`const ai=new Gx({apiKey:"${f.gemini()}"});ai.models.generateContent({model:"gemini-2.5-flash"});`)).toEqual(gemini);
    // Firebase AI Logic: the only key is the Firebase one, used for Gemini through Firebase.
    expect(scanBundle(`const m=Ga(Gb(Fc),{model:"gemini-2.5-flash"});m.generateContent("hi");`)).toEqual([]);
  });

  it("ignores the API key in google-services.json, even for a project named after Gemini", () => {
    const content = JSON.stringify(
      { project_info: { project_id: "gemini-chat-app" }, client: [{ api_key: [{ current_key: fake.firebaseWebKey() }] }] },
      null,
      2,
    );
    expect(findingsOf(RULE, [{ path: "android/app/google-services.json", content }])).toEqual([]);
  });

  it("leaves keys in .env files to the env rules", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: ".env", content: `STRIPE_SECRET_KEY=${fake.stripe()}\nVITE_OPENAI_API_KEY=${fake.openai()}\n` },
      { path: ".env.production.local", content: `OPENAI_API_KEY="${fake.openai()}"\n` },
    ]);
    expect(findings).toEqual([]);
  });

  it("leaves Supabase keys to the supabase-secret-key rule", () => {
    const content = `createClient(url, "${fake.supabaseSecret()}");\ncreateClient(url, "${fake.supabaseJwt("service_role")}");\n`;
    expect(findingsOf(RULE, [VITE_PKG, { path: "src/lib/admin.ts", content }])).toEqual([]);
  });

  it("ignores code that only describes key formats", () => {
    const content = `const STRIPE = /\\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/;\nconst hint = "Paste your key (it starts with sk_live_ or sk-proj-)";\n`;
    expect(findingsOf(RULE, [VITE_PKG, { path: "src/validate.ts", content }])).toEqual([]);
  });

  it("skips node_modules and lock files", () => {
    const result = scan([
      VITE_PKG,
      { path: "node_modules/stripe/esm/index.js", content: `"${fake.stripe()}"` },
      { path: "package-lock.json", content: `"${fake.openai()}"` },
    ]);
    expect(result.findings).toEqual([]);
  });
});

describe("hardcoded-secret: texts", () => {
  const providers = (): string[] => [fake.openai(), fake.anthropic(), fake.stripe(), fake.github(), fake.aws(), fake.groq(), fake.privateKey()];
  const placements: { path: string; variant: string | undefined }[] = [
    { path: "src/keys.ts", variant: undefined },
    { path: "dist/assets/index.js", variant: "build" },
    { path: "notes/keys.txt", variant: "source" },
    { path: "supabase/functions/keys/index.ts", variant: "server" },
    { path: "src/keys.test.ts", variant: "test" },
  ];
  const findings = placements.flatMap(({ path }) => {
    const keys = providers();
    const geminiLine = `new GoogleGenerativeAI("${fake.gemini()}");`;
    const content = keys.map((key) => `const key = ${JSON.stringify(key)};`).join("\n") + "\n" + geminiLine + "\n";
    return findingsOf(RULE, [VITE_PKG, { path, content }]);
  });

  it("covers every placement and provider", () => {
    expect(findings).toHaveLength(placements.length * 8);
    for (const { path, variant } of placements) {
      const own = findings.filter((f) => f.file === path);
      expect(own.map((f) => f.variant)).toEqual(Array(8).fill(variant));
    }
  });

  it("fills every placeholder in both languages", () => {
    for (const f of findings) {
      for (const lang of ["en", "pl"] as const) {
        const r = resolveFinding(hardcodedSecret, f, lang);
        const all = [r.title, r.what, r.impact, ...r.fix, r.rotate ?? "", r.prompts.generic, r.prompts.builder, r.prompts.agent];
        for (const text of all) {
          expect(text, `${f.variant}/${lang}`).not.toMatch(/\{[a-zA-Z]+\}/);
          expect(text.trim().length, `${f.variant}/${lang}`).toBeGreaterThan(0);
          expect(text).not.toContain("TODO");
        }
        expect(r.rotate, "every variant tells people to replace the key").toBeDefined();
        expect(r.fix.length).toBeGreaterThan(0);
      }
    }
  });

  it("uses the titles from the spec", () => {
    const client = findings.find((f) => f.variant === undefined && f.vars.provider === "Stripe secret key")!;
    const server = findings.find((f) => f.variant === "server" && f.vars.provider === "Stripe secret key")!;
    const source = findings.find((f) => f.variant === "source" && f.vars.provider === "Stripe secret key")!;
    expect(resolveFinding(hardcodedSecret, client, "en").title).toBe("Secret in browser code: Stripe secret key");
    expect(resolveFinding(hardcodedSecret, client, "pl").title).toBe("Sekret w kodzie przeglądarki: klucz sekretny Stripe");
    for (const f of [server, source]) {
      expect(resolveFinding(hardcodedSecret, f, "en").title).toBe("Secret written into source code: Stripe secret key");
      expect(resolveFinding(hardcodedSecret, f, "pl").title).toBe("Sekret wpisany w kod: klucz sekretny Stripe");
    }
  });

  it("hedges the wording when it can't tell where a file runs", () => {
    const source = findings.find((f) => f.variant === "source")!;
    expect(resolveFinding(hardcodedSecret, source, "en").what).toContain("can't tell for sure");
    expect(resolveFinding(hardcodedSecret, source, "pl").what).toContain("nie potrafi z całą pewnością");
  });

  it("explains that deleting the key from the code is not enough", () => {
    for (const f of findings) {
      const en = resolveFinding(hardcodedSecret, f, "en").rotate!;
      const pl = resolveFinding(hardcodedSecret, f, "pl").rotate!;
      expect(en).toMatch(/not enough/);
      expect(en).toMatch(/git history/);
      expect(pl).toMatch(/nie wystarczy/);
      expect(pl).toMatch(/histori[ia] git/);
      expect(en).toContain(f.vars.rotateWhere!);
    }
  });

  it("names no file in the prompts for chat builders (Lovable, Bolt, v0, Replit)", () => {
    for (const f of findings) {
      for (const lang of ["en", "pl"] as const) expect(resolveFinding(hardcodedSecret, f, lang).prompts.builder, `${f.variant}/${lang}`).not.toContain(f.file);
    }
  });

  it("tells the AI tool never to print the key, in every prompt", () => {
    for (const f of findings) {
      for (const lang of ["en", "pl"] as const) {
        const { prompts } = resolveFinding(hardcodedSecret, f, lang);
        for (const [tool, prompt] of Object.entries(prompts)) {
          const rule = lang === "en" ? /never print|do not print|don't show me/i : /nie wypisuj|nie pokazuj/i;
          expect(prompt, `${f.variant ?? "client"}/${tool}/${lang}`).toMatch(rule);
        }
      }
    }
  });

  it("says what a key allows without repeating the verb", () => {
    for (const f of findings) {
      const en = resolveFinding(hardcodedSecret, f, "en").impact;
      const pl = resolveFinding(hardcodedSecret, f, "pl").impact;
      expect(en, f.vars.provider).not.toMatch(/as you: use\b/);
      expect(pl, f.vars.provider).not.toMatch(/w Twoim imieniu: korzystać/);
      expect(pl.split("w Twoim imieniu").length, f.vars.provider).toBeLessThanOrEqual(2);
    }
  });

  it("names both AWS variables in their own sentences, never as one 'A / B' variable", () => {
    const [f] = findingsOf(RULE, [VITE_PKG, { path: "src/aws.ts", content: `const id = "${fake.aws()}";\n` }]);
    expect(f!.vars.envName).toBe("AWS_ACCESS_KEY_ID");
    for (const lang of ["en", "pl"] as const) {
      const r = resolveFinding(hardcodedSecret, f!, lang);
      const steps = [...r.fix, ...Object.values(r.prompts)].join("\n");
      expect(steps).toContain("AWS_SECRET_ACCESS_KEY");
      expect(steps).not.toContain("AWS_ACCESS_KEY_ID / ");
    }
    // Other providers get no extra sentence.
    const [openai] = findingsOf(RULE, [VITE_PKG, { path: "src/ai.ts", content: `const key = "${fake.openai()}";\n` }]);
    expect(openai!.vars).toMatchObject({ envName: "OPENAI_API_KEY", envNote: "", envNotePl: "" });
  });

  it("suggests a variable name and says what the key allows for Replicate, Perplexity and Resend", () => {
    const content = [`const a = "${fake.replicate()}";`, `const b = "${fake.perplexity()}";`, `const c = "${fake.resend()}";`].join("\n");
    const found = findingsOf(RULE, [VITE_PKG, { path: "src/keys.ts", content }]);
    expect(found.map((f) => [f.vars.envName, f.vars.abuse])).toEqual([
      ["REPLICATE_API_TOKEN", "run AI models that you pay for"],
      ["PERPLEXITY_API_KEY", "send requests to the AI service that you pay for"],
      ["RESEND_API_KEY", "send emails from your domain, for example phishing that seems to come from you"],
    ]);
    for (const f of found) expect(resolveFinding(hardcodedSecret, f, "pl").rotate).toContain(f.vars.rotateWherePl!);
  });

  it("links only to sources that apply to every provider", () => {
    const urls = hardcodedSecret.references.map((r) => r.url).join(" ");
    expect(urls).not.toMatch(/stripe\.com|firebase/);
    expect(urls).toMatch(/wiz\.io/);
  });

  it("never puts a key into a text", () => {
    const f = findings.find((x) => x.vars.provider === "Stripe secret key")!;
    for (const lang of ["en", "pl"] as const) {
      const r = resolveFinding(hardcodedSecret, f, lang);
      const text = JSON.stringify(r.prompts) + r.what + r.impact + r.fix.join("") + (r.rotate ?? "");
      expect(text).not.toMatch(/sk_live_[A-Za-z0-9]{20}/);
    }
  });
});

describe("hardcoded-secret: sample project", () => {
  it("fires on src/lib/payments.ts of the sample app", () => {
    const findings = scan(sampleProject()).findings.filter((f) => f.ruleId === RULE && f.file === "src/lib/payments.ts");
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ file: "src/lib/payments.ts", severity: "critical", vars: { provider: "Stripe secret key" } });
    expect(findings[0]!.variant).toBeUndefined();
  });

  it("triggers no other rule", () => {
    const project = [...cleanSampleProject(), ...sampleFiles(createFake(2026))];
    const fired = scan(project, { gitTracked: new Set(project.map((f) => f.path)) }).findings.map((f) => f.ruleId);
    expect(new Set(fired)).toEqual(new Set([RULE]));
  });
});
