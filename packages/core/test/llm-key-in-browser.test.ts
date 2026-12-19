import { describe, expect, it } from "vitest";
import { scan } from "../src/scan.js";
import { ruleById } from "../src/rules/index.js";
import { resolveFinding } from "../src/text.js";
import { sampleProject } from "../src/sample/index.js";
import { maskSecret } from "../src/secrets.js";
import { fake, findingsOf, NEXT_PKG, VITE_PKG } from "./helpers.js";
import type { SourceFile } from "../src/types.js";

const RULE = "llm-key-in-browser";

const sdkClient = (key = "import.meta.env.VITE_OPENAI_API_KEY", flag = "true") => `import OpenAI from "openai";

const openai = new OpenAI({
  apiKey: ${key},
  dangerouslyAllowBrowser: ${flag},
});

export const ask = (q: string) => openai.responses.create({ model: "gpt-4.1-mini", input: q });
`;

const inVite = (path: string, content: string): SourceFile[] => [VITE_PKG, { path, content }];

/** True when an excerpt shows more of a key than its masked form (10 characters in a row). */
function showsKey(excerpt: string, key: string): boolean {
  const masked = maskSecret(key);
  for (let i = 0; i + 10 <= key.length; i++) {
    const part = key.slice(i, i + 10);
    if (excerpt.includes(part) && !masked.includes(part)) return true;
  }
  return false;
}

describe("llm-key-in-browser: SDK browser flag", () => {
  it("flags dangerouslyAllowBrowser: true in browser code of a Vite app", () => {
    const findings = findingsOf(RULE, inVite("src/lib/ai.ts", sdkClient()));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "sdk-flag", file: "src/lib/ai.ts", line: 5, column: 3 });
    expect(findings[0]!.vars).toMatchObject({ provider: "OpenAI", providerPl: "OpenAI" });
    expect(findings[0]!.vars.rotateWhere).toContain("platform.openai.com");
    expect(findings[0]!.excerpt).toBe("dangerouslyAllowBrowser: true,");
  });

  it("names Anthropic for the Anthropic SDK in a Next.js client component", () => {
    const content = `"use client";
import Anthropic from "@anthropic-ai/sdk";
const client = new Anthropic({ apiKey: process.env.NEXT_PUBLIC_ANTHROPIC_API_KEY, dangerouslyAllowBrowser: true });
`;
    const findings = findingsOf(RULE, [NEXT_PKG, { path: "components/Chat.tsx", content }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ variant: "sdk-flag", line: 3 });
    expect(findings[0]!.vars.provider).toBe("Anthropic");
  });

  it("names the OpenAI-compatible service from baseURL", () => {
    const content = `const client = new OpenAI({
  baseURL: "https://openrouter.ai/api/v1",
  apiKey: import.meta.env.VITE_OPENROUTER_KEY,
  dangerouslyAllowBrowser: true,
});
`;
    const findings = findingsOf(RULE, inVite("src/ai/client.ts", content));
    expect(findings).toHaveLength(1);
    expect(findings[0]!.vars.provider).toBe("OpenRouter");
  });

  it("also applies to files it can't place (a Next.js file without \"use client\")", () => {
    const findings = findingsOf(RULE, [NEXT_PKG, { path: "lib/openai.ts", content: sdkClient() }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "sdk-flag" });
  });

  it("finds the minified flag in build output and masks the inlined key", () => {
    const key = fake.openai();
    const sdkError = `throw new Error("It looks like you're running in a browser-like environment.\\n\\nnew OpenAI({ apiKey, dangerouslyAllowBrowser: true });\\n")`;
    const bundle = `var Hn=class{constructor({baseURL:e,apiKey:t}={}){if(!t)${sdkError};this.baseURL=e||"https://api.openai.com/v1"}};${"x;".repeat(300)}const Ke=new Hn({apiKey:"${key}",dangerouslyAllowBrowser:!0});`;
    const findings = findingsOf(RULE, [{ path: "dist/assets/index-4f2a9c.js", content: bundle }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ variant: "sdk-flag", file: "dist/assets/index-4f2a9c.js" });
    expect(findings[0]!.column).toBe(bundle.indexOf("dangerouslyAllowBrowser:!0") + 1);
    expect(findings[0]!.vars.provider).toBe("OpenAI");
    expect(showsKey(findings[0]!.excerpt, key)).toBe(false);
    expect(findings[0]!.excerpt).toContain(maskSecret(key));
  });

  it("names the provider from the key's format when a bundle holds several SDKs", () => {
    const bundle = `var a={o:"https://api.openai.com/v1",c:"https://api.anthropic.com"};var Jw=new qx({apiKey:"${fake.anthropic()}",dangerouslyAllowBrowser:!0});`;
    const findings = findingsOf(RULE, [{ path: "dist/assets/index-9.js", content: bundle }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.vars.provider).toBe("Anthropic");
  });

  it("reports one finding per file, at the first occurrence", () => {
    const content = `${sdkClient()}\nconst second = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_API_KEY, dangerouslyAllowBrowser: true });\n`;
    const findings = findingsOf(RULE, inVite("src/lib/ai.ts", content));
    expect(findings).toHaveLength(1);
    expect(findings[0]!.line).toBe(5);
  });

  it("masks a key written on the same line as the flag", () => {
    const key = fake.anthropic();
    const content = `const c = new Anthropic({ apiKey: "${key}", dangerouslyAllowBrowser: true });\n`;
    const findings = findingsOf(RULE, inVite("src/lib/claude.ts", content));
    expect(findings).toHaveLength(1);
    expect(showsKey(findings[0]!.excerpt, key)).toBe(false);
    expect(findings[0]!.excerpt).toContain("dangerouslyAllowBrowser: true");
  });
});

describe("llm-key-in-browser: Anthropic browser header", () => {
  it("flags the header set by hand, once, instead of also reporting the direct call", () => {
    const content = `export async function ask(prompt: string) {
  const res = await fetch("https://api.anthropic.com/v1/messages", {
    method: "POST",
    headers: {
      "x-api-key": import.meta.env.VITE_ANTHROPIC_API_KEY,
      "anthropic-version": "2023-06-01",
      "anthropic-dangerous-direct-browser-access": "true",
      "content-type": "application/json",
    },
    body: JSON.stringify({ model: "claude-sonnet-4-5", max_tokens: 512, messages: [{ role: "user", content: prompt }] }),
  });
  return res.json();
}
`;
    const findings = findingsOf(RULE, inVite("src/lib/claude.ts", content));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "anthropic-header", line: 7 });
    expect(findings[0]!.vars.provider).toBe("Anthropic");
  });

  it("asks about headers.set(…, \"true\") in a file it can't place when no key is in sight", () => {
    const content = `const headers = new Headers();\nheaders.set("anthropic-dangerous-direct-browser-access", "true");\n`;
    const findings = findingsOf(RULE, [NEXT_PKG, { path: "lib/claude.ts", content }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "warning", variant: "unsure", line: 2 });
    const withKey = `const headers = new Headers({ "x-api-key": process.env.NEXT_PUBLIC_ANTHROPIC_API_KEY! });\n${content}`;
    expect(findingsOf(RULE, [NEXT_PKG, { path: "lib/claude.ts", content: withKey }])).toMatchObject([{ severity: "critical", variant: "anthropic-header" }]);
  });

  it("does not flag the Anthropic SDK's own code inside a bundle", () => {
    const bundle = `class Qe{buildHeaders(){return{Accept:"application/json",...this._options.dangerouslyAllowBrowser?{"anthropic-dangerous-direct-browser-access":"true"}:void 0,"anthropic-version":"2023-06-01"}}constructor({baseURL:e,apiKey:t}){this.baseURL=e||"https://api.anthropic.com";this.apiKey=t;this.headers={"x-api-key":t}}}`;
    expect(findingsOf(RULE, [{ path: "dist/assets/vendor-91ab.js", content: bundle }])).toEqual([]);
  });

  it("does not report the SDK's own header code even when the bundle holds a key", () => {
    const sdk = `class Ce{buildHeaders(){return{...this._options.dangerouslyAllowBrowser?{"anthropic-dangerous-direct-browser-access":"true"}:void 0}}}`;
    const bundle = `${sdk};const Ke=new Ce({apiKey:"${fake.anthropic()}",...Xe});`;
    expect(findingsOf(RULE, [{ path: "dist/assets/index-8.js", content: bundle }]).map((f) => f.variant)).not.toContain("anthropic-header");
  });

  it("does not flag the header set to false", () => {
    const content = `fetch(url, { headers: { "anthropic-dangerous-direct-browser-access": "false" } });\n`;
    expect(findingsOf(RULE, inVite("src/lib/claude.ts", content))).toEqual([]);
  });
});

describe("llm-key-in-browser: direct requests from browser code", () => {
  it("flags fetch to OpenAI with an Authorization header", () => {
    const content = `const OPENAI_KEY = import.meta.env.VITE_OPENAI_API_KEY;

export async function summarize(text: string) {
  const res = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: \`Bearer \${OPENAI_KEY}\` },
    body: JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: text }] }),
  });
  return res.json();
}
`;
    const findings = findingsOf(RULE, inVite("src/services/summary.ts", content));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical", variant: "direct-call", line: 4 });
    expect(findings[0]!.vars.provider).toBe("OpenAI");
  });

  it("flags a base URL kept in a constant and used for requests", () => {
    const content = `const BASE_URL = "https://api.openai.com/v1";
const headers = { Authorization: \`Bearer \${import.meta.env.VITE_OPENAI_API_KEY}\` };
export const chat = (body: string) => fetch(\`\${BASE_URL}/chat/completions\`, { method: "POST", headers, body });
`;
    const findings = findingsOf(RULE, inVite("src/lib/openai.ts", content));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ variant: "direct-call", line: 1 });
  });

  it("recognises regional API hosts", () => {
    const content = `export const ask = (body: string) =>
  fetch("https://eu.api.openai.com/v1/responses", { method: "POST", headers: { Authorization: "Bearer " + import.meta.env.VITE_OPENAI_KEY }, body });
`;
    const findings = findingsOf(RULE, inVite("src/lib/ask.ts", content));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ variant: "direct-call", line: 2, vars: { provider: "OpenAI" } });
  });

  it("flags Gemini called with ?key= and names Google Gemini", () => {
    const content = `const KEY = import.meta.env.VITE_GEMINI_API_KEY;
export const generate = (prompt: string) =>
  fetch(\`https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=\${KEY}\`, {
    method: "POST",
    body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }] }),
  });
`;
    const findings = findingsOf(RULE, inVite("src/lib/gemini.ts", content));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ variant: "direct-call", line: 3 });
    expect(findings[0]!.vars).toMatchObject({ provider: "Google Gemini", providerPl: "Google Gemini" });
  });

  it("flags a direct call in build output and masks the inlined key", () => {
    const key = fake.groq();
    const bundle = `${"var a=1;".repeat(50)}async function Rt(e){return(await fetch("https://api.groq.com/openai/v1/chat/completions",{method:"POST",headers:{Authorization:"Bearer ${key}","Content-Type":"application/json"},body:JSON.stringify(e)})).json()}`;
    const findings = findingsOf(RULE, [{ path: "dist/assets/index-77e1.js", content: bundle }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ variant: "direct-call", vars: { provider: "Groq" } });
    expect(showsKey(findings[0]!.excerpt, key)).toBe(false);
  });

  it("masks a key of a provider without a recognisable key format", () => {
    const key = ["sk", fake.random(32, "0123456789abcdef")].join("-");
    const content = `fetch("https://api.deepseek.com/chat/completions", { headers: { Authorization: "Bearer ${key}" } });\n`;
    const findings = findingsOf(RULE, inVite("src/lib/deepseek.ts", content));
    expect(findings).toHaveLength(1);
    expect(findings[0]!.vars).toMatchObject({ provider: "DeepSeek", rotateWhere: "your DeepSeek account" });
    expect(showsKey(findings[0]!.excerpt, key)).toBe(false);
    expect(findings[0]!.excerpt).toContain(maskSecret(key));
  });

  it("flags the endpoint that mints Realtime keys, which needs the real key", () => {
    const content = `export const token = () => fetch("https://api.openai.com/v1/realtime/client_secrets", {
  method: "POST",
  headers: { Authorization: "Bearer " + import.meta.env.VITE_OPENAI_API_KEY },
});
`;
    const findings = findingsOf(RULE, inVite("src/voice/token.ts", content));
    expect(findings).toHaveLength(1);
    expect(findings[0]!.variant).toBe("direct-call");
  });

  it("reports another provider in a file that already has an SDK finding", () => {
    const content = `${sdkClient()}
export const draw = (prompt: string) => fetch(\`https://generativelanguage.googleapis.com/v1beta/models/imagen:predict?key=\${import.meta.env.VITE_GEMINI_API_KEY}\`, { method: "POST", body: prompt });
`;
    const findings = findingsOf(RULE, inVite("src/lib/ai.ts", content));
    expect(findings.map((f) => [f.variant, f.vars.provider])).toEqual([
      ["sdk-flag", "OpenAI"],
      ["direct-call", "Google Gemini"],
    ]);
  });
});

describe("llm-key-in-browser: false-positive traps", () => {
  it("ignores server code using the OpenAI SDK, even with the flag", () => {
    const findings = findingsOf(RULE, [
      NEXT_PKG,
      { path: "app/api/chat/route.ts", content: sdkClient("process.env.OPENAI_API_KEY") },
      {
        path: "supabase/functions/suggest/index.ts",
        content: `const res = await fetch("https://api.openai.com/v1/chat/completions", { headers: { Authorization: \`Bearer \${Deno.env.get("OPENAI_API_KEY")}\` } });\n`,
      },
    ]);
    expect(findings).toEqual([]);
  });

  it("ignores browser code that calls the app's own endpoint", () => {
    const content = `export async function ask(prompt: string, token: string) {
  const res = await fetch("/api/chat", {
    method: "POST",
    headers: { Authorization: \`Bearer \${token}\` },
    body: JSON.stringify({ prompt }),
  });
  return res.json();
}
`;
    expect(findingsOf(RULE, inVite("src/lib/chat.ts", content))).toEqual([]);
  });

  it("ignores an OpenAI Realtime WebRTC session with an ephemeral key from the server", () => {
    const content = `export async function startVoice() {
  const tokenResponse = await fetch("/token");
  const data = await tokenResponse.json();
  const EPHEMERAL_KEY = data.value;
  const pc = new RTCPeerConnection();
  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  const sdpResponse = await fetch("https://api.openai.com/v1/realtime/calls", {
    method: "POST",
    body: offer.sdp,
    headers: { Authorization: \`Bearer \${EPHEMERAL_KEY}\`, "Content-Type": "application/sdp" },
  });
  await pc.setRemoteDescription({ type: "answer", sdp: await sdpResponse.text() });
}
`;
    expect(findingsOf(RULE, inVite("src/voice/session.ts", content))).toEqual([]);
  });

  it("ignores dangerouslyAllowBrowser: false", () => {
    expect(findingsOf(RULE, inVite("src/lib/ai.ts", sdkClient(undefined, "false")))).toEqual([]);
  });

  it("ignores direct requests in a Next.js file without \"use client\" (it may run on the server)", () => {
    const content = `export async function ask(prompt: string) {
  return fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: { Authorization: \`Bearer \${process.env.OPENAI_API_KEY}\` },
    body: JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: prompt }] }),
  });
}
`;
    expect(findingsOf(RULE, [NEXT_PKG, { path: "app/actions/ask.ts", content }])).toEqual([]);
  });

  it("ignores the flag in comments, strings, docs and JSX text", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "src/lib/a.ts", content: `// dangerouslyAllowBrowser: true,\n/* new OpenAI({ dangerouslyAllowBrowser: true }) */\nexport const x = 1;\n` },
      { path: "src/lib/b.ts", content: `export const hint = "Set dangerouslyAllowBrowser: true to run in the browser";\n` },
      { path: "src/pages/Docs.tsx", content: `export const Docs = () => <p>Never ship dangerouslyAllowBrowser: true to production.</p>;\n` },
      { path: "README.md", content: "Don't use dangerouslyAllowBrowser: true in production.\n" },
    ]);
    expect(findings).toEqual([]);
  });

  it("ignores the SDK's own error message in a bundle", () => {
    const bundle = `if(!o.dangerouslyAllowBrowser&&Zt())throw new Ve("It looks like you're running in a browser-like environment.\\n\\nnew OpenAI({ apiKey, dangerouslyAllowBrowser: true });\\n");this.baseURL=e||"https://api.openai.com/v1";`;
    expect(findingsOf(RULE, [{ path: "dist/assets/index-1.js", content: bundle }])).toEqual([]);
  });

  it("ignores a library that passes its configured key along inside a bundle", () => {
    const bundle = `this.clientConfig={apiKey:this.apiKey,organization:this.organization,dangerouslyAllowBrowser:!0,...e?.configuration};`;
    expect(findingsOf(RULE, [{ path: "dist/assets/langchain-2.js", content: bundle }])).toEqual([]);
  });

  it("in a bundle, flags library code in browser mode only when a real key is bundled too", () => {
    const library = `class Bn{constructor(e){const t=e?.apiKey;this.clientConfig={apiKey:t,organization:e?.organization,dangerouslyAllowBrowser:!0}}}`;
    expect(findingsOf(RULE, [{ path: "dist/assets/vendor-5.js", content: library }])).toEqual([]);
    const withKey = `${library};const Fe=new Bn({apiKey:"${fake.openai()}"});`;
    const findings = findingsOf(RULE, [{ path: "dist/assets/index-5.js", content: withKey }]);
    expect(findings).toHaveLength(1);
    expect(findings[0]!.variant).toBe("sdk-flag");
  });

  it("ignores an SDK-style default base URL in readable code", () => {
    const content = `export class GroqClient {
  constructor({ apiKey, baseURL } = {}) {
    this.apiKey = apiKey;
    this.baseURL = baseURL || "https://api.groq.com";
  }
}
`;
    expect(findingsOf(RULE, inVite("public/vendor/groq-client.js", content))).toEqual([]);
  });

  it("treats a minified file outside the build folder as a bundle too", () => {
    const vendored = `${"var a=1;".repeat(500)}class Bn{constructor(e){this.clientConfig={apiKey:e?.apiKey,dangerouslyAllowBrowser:!0}}}`;
    expect(findingsOf(RULE, inVite("public/vendor/ai-widget.min.js", vendored))).toEqual([]);
  });

  it("in a bundle, ignores direct requests when no key can be seen", () => {
    const bundle = `async function Rt(e,t){return fetch("https://api.openai.com/v1/chat/completions",{method:"POST",headers:{Authorization:"Bearer "+t},body:JSON.stringify(e)})}`;
    expect(findingsOf(RULE, [{ path: "dist/assets/chat-widget.js", content: bundle }])).toEqual([]);
  });

  it("ignores tests, which need the flag in a browser-like test environment", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "src/lib/ai.test.ts", content: sdkClient('"test-key"') },
      { path: "src/__tests__/chat.tsx", content: sdkClient() },
      { path: "src/setupTests.ts", content: sdkClient() },
      { path: "src/components/Chat.cy.tsx", content: sdkClient() },
      { path: "src/test-utils.tsx", content: sdkClient() },
    ]);
    expect(findings).toEqual([]);
  });

  it("ignores apps where each user enters their own key", () => {
    const content = `export function makeClient() {
  const apiKey = localStorage.getItem("openai_api_key") ?? "";
  return new OpenAI({ apiKey, dangerouslyAllowBrowser: true });
}
export const call = (prompt: string) =>
  fetch("https://api.openai.com/v1/chat/completions", {
    headers: { Authorization: "Bearer " + localStorage.getItem("openai_api_key") },
    body: prompt,
  });
`;
    expect(findingsOf(RULE, inVite("src/lib/byok.ts", content))).toEqual([]);
  });

  it("still flags a user-key app that falls back to the developer's key", () => {
    const fromEnv = `const apiKey = localStorage.getItem("openai_api_key") || import.meta.env.VITE_OPENAI_API_KEY;
const client = new OpenAI({ apiKey, dangerouslyAllowBrowser: true });
`;
    expect(findingsOf(RULE, inVite("src/lib/byok.ts", fromEnv))).toHaveLength(1);
    const hardcoded = `const client = new OpenAI({ apiKey: localStorage.getItem("openai_api_key") || "${fake.openai()}", dangerouslyAllowBrowser: true });
`;
    expect(findingsOf(RULE, inVite("src/lib/byok.ts", hardcoded))).toHaveLength(1);
  });

  it("ignores the SDK pointed at the app's own proxy with a placeholder key", () => {
    const content = `export const client = new OpenAI({
  baseURL: \`\${window.location.origin}/api/openai\`,
  apiKey: "unused",
  dangerouslyAllowBrowser: true,
});
export const viaRoute = new OpenAI({ baseURL: "/api/ai", apiKey: session.access_token, dangerouslyAllowBrowser: true });
export const viaEdgeFunction = new OpenAI({
  baseURL: \`\${import.meta.env.VITE_SUPABASE_URL}/functions/v1/openai-proxy\`,
  apiKey: session.access_token,
  dangerouslyAllowBrowser: true,
});
`;
    expect(findingsOf(RULE, inVite("src/lib/ai.ts", content))).toEqual([]);
  });

  it("ignores a Realtime client created with an ephemeral client secret", () => {
    const content = `const { client_secret } = await (await fetch("/session")).json();
const client = new OpenAI({ apiKey: client_secret.value, dangerouslyAllowBrowser: true });
`;
    expect(findingsOf(RULE, inVite("src/voice/client.ts", content))).toEqual([]);
  });

  it("ignores the Gemini Live API with an ephemeral token", () => {
    const content = `const token = await (await fetch("/api/live-token")).text();
const apiKey = token;
const ws = new WebSocket(\`wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1alpha.GenerativeService.BidiGenerateContentConstrained?access_token=\${token}\`);
`;
    expect(findingsOf(RULE, inVite("src/live/socket.ts", content))).toEqual([]);
  });

  it("ignores provider URLs in comments, links to dashboards and files that set no key", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "src/lib/a.ts", content: `// Docs: https://api.openai.com/v1/chat/completions\nconst apiKey = import.meta.env.VITE_SOME_KEY;\n` },
      { path: "src/pages/Settings.tsx", content: `export const Help = () => <a href="https://platform.openai.com/api-keys">Get an apiKey</a>;\n` },
      { path: "src/lib/status.ts", content: `export const STATUS = fetch("https://api.openai.com/v1/models").then((r) => r.ok);\n` },
    ]);
    expect(findings).toEqual([]);
  });

  it("ignores a list of providers that only names key variables in strings", () => {
    const content = `export const PROVIDERS = [
  { id: "openai", label: "OpenAI", baseURL: "https://api.openai.com/v1", envVar: "OPENAI_API_KEY" },
  { id: "groq", label: "Groq", baseURL: "https://api.groq.com/openai/v1", envVar: "GROQ_API_KEY" },
];
`;
    expect(findingsOf(RULE, inVite("src/config/providers.ts", content))).toEqual([]);
  });

  it("ignores type declarations", () => {
    const content = `export interface BrowserClientOptions { apiKey: string; dangerouslyAllowBrowser: true }\n`;
    expect(findingsOf(RULE, inVite("src/types/ai.d.ts", content))).toEqual([]);
  });

  it("ignores SDK base URLs inside a bundle", () => {
    const bundle = `class Ge{constructor({apiKey:e,baseURL:t}){this.apiKey=e;this.baseURL=t||"https://generativelanguage.googleapis.com/v1beta";this.headers={"x-goog-api-key":e}}}`;
    expect(findingsOf(RULE, [{ path: "dist/assets/vendor-3.js", content: bundle }])).toEqual([]);
    // A key inlined next to a bundled SDK is reported by hardcoded-secret; the SDK's default URL is not a direct call.
    const withKey = `class Gq{constructor({apiKey:e,baseURL:t}){this.baseURL=t||"https://api.groq.com";this.headers={Authorization:"Bearer "+e}}};const q=new Gq({apiKey:"${fake.groq()}"});`;
    expect(findingsOf(RULE, [{ path: "dist/assets/index-3.js", content: withKey }])).toEqual([]);
  });

  it("ignores an SDK client that fetches a short-lived key at run time", () => {
    const content = `export const client = new OpenAI({
  apiKey: async () => (await fetch("/api/ai-token")).text(),
  dangerouslyAllowBrowser: true,
});
`;
    expect(findingsOf(RULE, inVite("src/lib/ai.ts", content))).toEqual([]);
  });

  it("respects shipbelt-ignore comments", () => {
    const content = `const c = new OpenAI({
  apiKey: import.meta.env.VITE_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true, // shipbelt-ignore
});
`;
    expect(findingsOf(RULE, inVite("src/lib/ai.ts", content))).toEqual([]);
  });
});

describe("llm-key-in-browser: requests, not mentions of a provider", () => {
  it("ignores code samples, catalogues and settings lists that never send a request", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      {
        path: "src/pages/Docs.tsx",
        content: ['const SAMPLE = `curl https://api.openai.com/v1/chat/completions -H "Authorization: Bearer $OPENAI_API_KEY"`;', "export const Docs = () => <pre>{SAMPLE}</pre>;", ""].join("\n"),
      },
      {
        path: "src/components/CodeSample.tsx",
        content: [
          "export const LINES = [",
          `  'const res = await fetch("https://api.openai.com/v1/chat/completions", {',`,
          "  '  headers: { Authorization: `Bearer ${apiKey}` },',",
          "  '});',",
          "];",
          "",
        ].join("\n"),
      },
      { path: "src/data/models.ts", content: `export const MODELS = [\n  { provider: "OpenAI", endpoint: "https://api.openai.com/v1/chat/completions", requiresApiKey: true },\n];\n` },
      { path: "src/data/links.ts", content: `export const LINKS = { openai: "https://api.openai.com/v1" };\nexport const hasApiKey = (s: { apiKey?: string }) => Boolean(s.apiKey);\n` },
      {
        path: "src/lib/providers.ts",
        content: `export const PROVIDERS = [
  { id: "openai", name: "OpenAI", defaultBaseUrl: "https://api.openai.com/v1", needsApiKey: true },
  { id: "groq", name: "Groq", defaultBaseUrl: "https://api.groq.com/openai/v1", needsApiKey: true },
];
export function headers(apiKey: string) { return { Authorization: \`Bearer \${apiKey}\` }; }
`,
      },
    ]);
    expect(findings).toEqual([]);
  });

  it("only warns when the key comes from app state or a parameter (each user may bring their own)", () => {
    const store = `import { useSettings } from "@/store/settings";
export async function send(messages: unknown[]) {
  const { apiKey } = useSettings.getState();
  const res = await fetch("https://api.openai.com/v1/chat/completions", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: \`Bearer \${apiKey}\` },
    body: JSON.stringify({ model: "gpt-4o-mini", messages }),
  });
  return res.json();
}
`;
    const param = `import OpenAI from "openai";
export function client(userKey: string) { return new OpenAI({ apiKey: userKey, dangerouslyAllowBrowser: true }); }
`;
    const findings = findingsOf(RULE, [VITE_PKG, { path: "src/lib/chat.ts", content: store }, { path: "src/lib/byok.ts", content: param }]);
    expect(findings).toMatchObject([
      { file: "src/lib/byok.ts", severity: "warning", variant: "unsure", line: 2 },
      { file: "src/lib/chat.ts", severity: "warning", variant: "unsure", line: 4, vars: { provider: "OpenAI" } },
    ]);
    expect(resolveFinding(ruleById(RULE)!, findings[1]!, "en").title).toBe("OpenAI API called from the browser: check where the key comes from");
  });

  it("ignores an SDK-style default base URL in vendored SDK code", () => {
    const content = `export class OpenAI {
  constructor({ apiKey, baseURL, ...opts } = {}) {
    const options = { apiKey, ...opts, baseURL: baseURL || \`https://api.openai.com/v1\` };
    this.baseURL = options.baseURL;
    this.apiKey = apiKey;
  }
  request(path, body) {
    return fetch(this.baseURL + path, { method: "POST", headers: { Authorization: \`Bearer \${this.apiKey}\` }, body });
  }
}
`;
    expect(findingsOf(RULE, inVite("src/vendor/openai/client.mjs", content))).toEqual([]);
  });
});

describe("llm-key-in-browser: base URLs in app code", () => {
  it("flags an axios instance with the provider's base URL and a key header", () => {
    const content = `import axios from "axios";
const openai = axios.create({
  baseURL: "https://api.openai.com/v1",
  headers: { "Content-Type": "application/json", Authorization: \`Bearer \${import.meta.env.VITE_AI_KEY}\` },
});
export const chat = (q: string) => openai.post("/chat/completions", { model: "gpt-4o-mini", messages: [{ role: "user", content: q }] });
`;
    expect(findingsOf(RULE, inVite("src/services/openai.ts", content))).toMatchObject([{ severity: "critical", variant: "direct-call", line: 3 }]);
  });

  it.each(["baseUrl", "baseURL"])("flags `const %s = …` used to build the request URL", (name) => {
    const content = `const ${name} = "https://api.groq.com/openai/v1";
export const ask = (q: string) =>
  fetch(\`\${${name}}/chat/completions\`, { method: "POST", headers: { Authorization: \`Bearer \${import.meta.env.VITE_GROQ_API_KEY}\` }, body: q });
`;
    expect(findingsOf(RULE, inVite("src/lib/ai.ts", content))).toMatchObject([{ severity: "critical", variant: "direct-call", line: 1, vars: { provider: "Groq" } }]);
  });

  it("flags Azure OpenAI, which takes the key in an api-key header", () => {
    const content = `export const ask = (q: string) => fetch("https://my-resource.openai.azure.com/openai/deployments/gpt-4o/chat/completions?api-version=2024-10-21", {
  method: "POST",
  headers: { "Content-Type": "application/json", "api-key": import.meta.env.VITE_AZURE_OPENAI_KEY },
  body: JSON.stringify({ messages: [{ role: "user", content: q }] }),
});
`;
    expect(findingsOf(RULE, inVite("src/lib/azure.ts", content))).toMatchObject([
      { severity: "critical", variant: "direct-call", vars: { provider: "Azure OpenAI", rotateWherePl: "portal Azure" } },
    ]);
  });

  it("counts SvelteKit's public env modules as the developer's key", () => {
    const content = `<script>
  import { env } from "$env/dynamic/public";
  async function ask(q) {
    const r = await fetch("https://api.openai.com/v1/chat/completions", { method: "POST", headers: { Authorization: \`Bearer \${env.PUBLIC_OPENAI_KEY}\` }, body: q });
    return r.json();
  }
</script>
`;
    const svelte = { path: "package.json", content: JSON.stringify({ devDependencies: { "@sveltejs/kit": "^2.0.0", svelte: "^5.0.0", vite: "^7.0.0" } }) };
    expect(findingsOf(RULE, [svelte, { path: "src/routes/chat/+page.svelte", content }])).toMatchObject([{ severity: "critical", variant: "direct-call" }]);
  });
});

describe("llm-key-in-browser: env values that never reach the browser", () => {
  const claude = `import Anthropic from "@anthropic-ai/sdk";\nexport const anthropic = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY!, dangerouslyAllowBrowser: true });\n`;

  it("ignores a server-only variable with the flag in a Next.js file it can't place", () => {
    const findings = findingsOf(RULE, [NEXT_PKG, { path: "lib/openai.ts", content: sdkClient("process.env.OPENAI_API_KEY") }, { path: "lib/claude.ts", content: claude }]);
    expect(findings).toEqual([]);
  });

  it("flags it when next.config copies the variable into the bundle", () => {
    const config = { path: "next.config.js", content: `module.exports = { env: { OPENAI_API_KEY: process.env.OPENAI_API_KEY } };\n` };
    const findings = findingsOf(RULE, [NEXT_PKG, config, { path: "lib/openai.ts", content: sdkClient("process.env.OPENAI_API_KEY") }]);
    expect(findings).toMatchObject([{ severity: "critical", variant: "sdk-flag", file: "lib/openai.ts" }]);
  });

  it("in a Vite app, counts process.env only through define in vite.config", () => {
    const client = { path: "src/lib/ai.ts", content: sdkClient("process.env.OPENAI_API_KEY") };
    expect(findingsOf(RULE, [VITE_PKG, client])).toEqual([]);
    const config = { path: "vite.config.ts", content: `export default defineConfig({ define: { "process.env.OPENAI_API_KEY": JSON.stringify(process.env.OPENAI_API_KEY) } });\n` };
    expect(findingsOf(RULE, [VITE_PKG, config, client])).toMatchObject([{ severity: "critical", variant: "sdk-flag" }]);
  });

  it("in a Create React App, counts only REACT_APP_ variables", () => {
    const cra = { path: "package.json", content: JSON.stringify({ dependencies: { react: "^19.0.0", "react-scripts": "5.0.1" } }) };
    expect(findingsOf(RULE, [cra, { path: "src/ai.js", content: sdkClient("process.env.OPENAI_API_KEY") }])).toEqual([]);
    expect(findingsOf(RULE, [cra, { path: "src/ai.js", content: sdkClient("process.env.REACT_APP_OPENAI_API_KEY") }])).toMatchObject([{ severity: "critical" }]);
  });
});

describe("llm-key-in-browser: SDKs that need no browser flag", () => {
  /** Google AI Studio's generated Vite app: the key goes into the bundle through vite.config's define. */
  const aiStudio = (service: string): SourceFile[] => [
    { path: "package.json", content: JSON.stringify({ dependencies: { "@google/genai": "^1.0.0", react: "^19.0.0" }, devDependencies: { vite: "^7.0.0" } }) },
    {
      path: "vite.config.ts",
      content: `import { defineConfig, loadEnv } from "vite";
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, ".", "");
  return {
    define: {
      "process.env.API_KEY": JSON.stringify(env.GEMINI_API_KEY),
      "process.env.GEMINI_API_KEY": JSON.stringify(env.GEMINI_API_KEY),
    },
  };
});
`,
    },
    { path: "services/geminiService.ts", content: service },
  ];

  it("flags new GoogleGenAI({ apiKey }) with a key that vite.config puts into the bundle", () => {
    const service = `import { GoogleGenAI } from "@google/genai";\nconst ai = new GoogleGenAI({ apiKey: process.env.API_KEY });\nexport const ask = (q: string) => ai.models.generateContent({ model: "gemini-2.5-flash", contents: q });\n`;
    const findings = findingsOf(RULE, aiStudio(service));
    expect(findings).toMatchObject([{ severity: "critical", variant: "sdk-browser", file: "services/geminiService.ts", line: 2, vars: { provider: "Google Gemini" } }]);
    expect(findings[0]!.vars).toMatchObject({ keySource: "it reads the key from process.env.API_KEY", keySourcePl: "czyta klucz z process.env.API_KEY" });
    const pl = resolveFinding(ruleById(RULE)!, findings[0]!, "pl");
    expect(pl.what).toContain("a czyta klucz z process.env.API_KEY");
  });

  it("flags the Vercel AI SDK's providers and the older Gemini SDK given the developer's key", () => {
    const key = fake.gemini();
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "src/lib/openai.ts", content: `import { createOpenAI } from "@ai-sdk/openai";\nexport const openai = createOpenAI({ apiKey: import.meta.env.VITE_OPENAI_API_KEY });\n` },
      { path: "src/lib/gemini.ts", content: `import { GoogleGenerativeAI } from "@google/generative-ai";\nconst KEY = "${key}";\nexport const genAI = new GoogleGenerativeAI(KEY);\n` },
    ]);
    expect(findings).toMatchObject([
      { file: "src/lib/gemini.ts", severity: "critical", variant: "sdk-browser", line: 3, vars: { provider: "Google Gemini", keySource: "the key is written into the code" } },
      { file: "src/lib/openai.ts", severity: "critical", variant: "sdk-browser", vars: { provider: "OpenAI" } },
    ]);
  });

  it("ignores user keys, the app's own proxy, server-only variables and files that may run on the server", () => {
    const findings = findingsOf(RULE, [
      VITE_PKG,
      { path: "src/lib/byok.ts", content: `import { createOpenAI } from "@ai-sdk/openai";\nexport const forUser = (userKey: string) => createOpenAI({ apiKey: userKey });\n` },
      { path: "src/lib/stored.ts", content: `import { GoogleGenAI } from "@google/genai";\nexport const ai = new GoogleGenAI({ apiKey: localStorage.getItem("gemini_key") ?? "" });\n` },
      {
        path: "src/lib/proxy.ts",
        content: `import { GoogleGenAI } from "@google/genai";\nexport const ai = new GoogleGenAI({ apiKey: import.meta.env.VITE_GEMINI_API_KEY, httpOptions: { baseUrl: "/api/gemini" } });\n`,
      },
      { path: "src/lib/global.ts", content: `export const ai = new GoogleGenAI({ apiKey: import.meta.env.VITE_GEMINI_API_KEY });\n` },
    ]);
    expect(findings).toEqual([]);
    const next = findingsOf(RULE, [
      NEXT_PKG,
      { path: "components/Chat.tsx", content: `"use client";\nimport { GoogleGenAI } from "@google/genai";\nconst ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });\n` },
      { path: "lib/gemini.ts", content: `import { GoogleGenAI } from "@google/genai";\nexport const ai = new GoogleGenAI({ apiKey: process.env.NEXT_PUBLIC_GEMINI_API_KEY });\n` },
      { path: "app/api/chat/route.ts", content: `import { createOpenAI } from "@ai-sdk/openai";\nconst openai = createOpenAI({ apiKey: "${fake.openai()}" });\n` },
    ]);
    expect(next).toEqual([]);
  });
});

describe("llm-key-in-browser: summary", () => {
  it("says when a key of unknown origin only gets a warning and when it gets nothing", () => {
    // A key from elsewhere: browser mode gets a warning, an SDK client nothing at all.
    const unknownKey = (code: string) => findingsOf(RULE, inVite("src/lib/ai.ts", code));
    expect(unknownKey(sdkClient("settings.apiKey")).map((f) => f.severity)).toEqual(["warning"]);
    expect(unknownKey(`import { GoogleGenAI } from "@google/genai";\nexport const make = (settings: { apiKey: string }) => new GoogleGenAI({ apiKey: settings.apiKey });\n`)).toEqual([]);
    const { description } = ruleById(RULE)!.summary;
    expect(description.en).toContain("An SDK client is reported when its key is written into the code or comes from a public variable. For browser mode and direct requests, when shipbelt can't see where the key comes from");
    expect(description.pl).toContain("Klient SDK jest zgłaszany, gdy jego klucz jest wpisany w kod albo pochodzi z publicznej zmiennej. Przy trybie przeglądarki i bezpośrednich zapytaniach, gdy shipbelt nie widzi, skąd pochodzi klucz");
  });
});

describe("llm-key-in-browser: Polish texts", () => {
  it("names where to replace a Gemini key in Polish, without English or nested parentheses", () => {
    const content = `const KEY = import.meta.env.VITE_GEMINI_API_KEY;\nexport const ask = (q: string) => fetch(\`https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key=\${KEY}\`, { method: "POST", body: q });\n`;
    const [finding] = findingsOf(RULE, inVite("src/lib/gemini.ts", content));
    const rotate = resolveFinding(ruleById(RULE)!, finding!, "pl").rotate!;
    expect(rotate).toContain("Google AI Studio → API keys albo Google Cloud Console → Credentials");
    expect(rotate).not.toMatch(/\bor\b|\)\)/);
  });
});

describe("llm-key-in-browser: texts", () => {
  const rule = ruleById(RULE)!;

  it("fills every placeholder in both languages, for every variant", () => {
    const findings = [
      ...findingsOf(RULE, inVite("src/lib/ai.ts", sdkClient())),
      ...findingsOf(RULE, inVite("src/lib/c.ts", `headers.set("x-api-key", import.meta.env.VITE_ANTHROPIC_API_KEY);\nheaders.set("anthropic-dangerous-direct-browser-access", "true");\n`)),
      ...findingsOf(RULE, inVite("src/lib/m.ts", `fetch("https://api.mistral.ai/v1/chat/completions", { headers: { Authorization: "Bearer " + import.meta.env.VITE_MISTRAL_API_KEY } });\n`)),
      ...findingsOf(RULE, [{ path: "dist/assets/x.js", content: `new Q({apiKey:"${fake.random(40)}1Ab",dangerouslyAllowBrowser:!0})` }]),
      ...findingsOf(RULE, inVite("src/lib/u.ts", `export const ask = (key: string) => fetch("https://api.mistral.ai/v1/chat/completions", { headers: { Authorization: "Bearer " + key } });\n`)),
      ...findingsOf(RULE, inVite("src/lib/g.ts", `import { GoogleGenAI } from "@google/genai";\nconst ai = new GoogleGenAI({ apiKey: import.meta.env.VITE_GEMINI_API_KEY });\n`)),
    ];
    expect(findings.map((f) => f.variant)).toEqual(["sdk-flag", "anthropic-header", "direct-call", "sdk-flag", "unsure", "sdk-browser"]);
    expect(findings[3]!.vars.provider).toBe("AI");
    for (const finding of findings) {
      for (const lang of ["en", "pl"] as const) {
        const resolved = resolveFinding(rule, finding, lang);
        const all = [resolved.title, resolved.what, resolved.impact, ...resolved.fix, resolved.rotate ?? "", ...Object.values(resolved.prompts)];
        for (const text of all) expect(text, `${finding.variant} ${lang}: ${text}`).not.toMatch(/\{[a-zA-Z]+\}/);
        expect(resolved.rotate).toBeTruthy();
        for (const prompt of Object.values(resolved.prompts)) {
          expect(prompt).toMatch(lang === "en" ? /(never|not|don't) (print|show)/i : /nie (wypisuj|pokazuj)/i);
        }
        // Prompts for chat builders (Lovable, Bolt, v0, Replit) name no files.
        expect(resolved.prompts.builder, `${finding.variant} ${lang}`).not.toContain(finding.file);
      }
    }
  });

  it("has no unfinished texts and cites its sources", () => {
    expect(JSON.stringify(rule.text)).not.toContain("TODO");
    expect(rule.references.map((r) => r.url)).toEqual(
      expect.arrayContaining(["https://github.com/openai/openai-node", "https://github.com/anthropics/anthropic-sdk-typescript"]),
    );
  });
});

describe("llm-key-in-browser: sample project", () => {
  it("flags src/lib/ai.ts of TaskNest, and no other rule fires on that file", () => {
    const result = scan(sampleProject());
    const mine = result.findings.filter((f) => f.ruleId === RULE);
    expect(mine).toHaveLength(1);
    expect(mine[0]).toMatchObject({ file: "src/lib/ai.ts", variant: "sdk-flag", vars: { provider: "OpenAI" } });
    expect(result.findings.filter((f) => f.file === "src/lib/ai.ts").map((f) => f.ruleId)).toEqual([RULE]);
  });
});
