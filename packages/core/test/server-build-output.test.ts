import { describe, expect, it } from "vitest";
import { scan } from "../src/scan.js";
import type { SourceFile } from "../src/types.js";
import { fake } from "./helpers.js";

// Full-stack frameworks write their server bundle into dist/ or build/, next to what browsers
// download. A key built into that bundle on purpose (SvelteKit's $env/static/private) or
// written into server code must not be reported as "build output that browsers download".

const pkg = (deps: Record<string, string>, scripts: Record<string, string> = {}): SourceFile => ({
  path: "package.json",
  content: JSON.stringify({ dependencies: deps, scripts }),
});

/** severity/rule/variant/file of every finding, for compact comparisons. */
function summary(files: SourceFile[]): string[] {
  return scan(files).findings.map((f) => `${f.severity} ${f.ruleId} ${f.variant ?? "-"} ${f.file}`);
}

describe("server bundles in build output", () => {
  it("SvelteKit with adapter-node: a private env value in build/server/ is no browser leak", () => {
    const key = fake.openai();
    const files: SourceFile[] = [
      pkg({ "@sveltejs/kit": "^2.0.0", "@sveltejs/adapter-node": "^5.0.0", svelte: "^5.0.0", vite: "^7.0.0", openai: "^5.0.0" }),
      { path: ".gitignore", content: "/build\n.env\n" },
      { path: ".env", content: `OPENAI_API_KEY=${key}\n` },
      {
        path: "src/routes/api/chat/+server.ts",
        content: 'import { OPENAI_API_KEY } from "$env/static/private";\nimport OpenAI from "openai";\nconst openai = new OpenAI({ apiKey: OPENAI_API_KEY });\n',
      },
      { path: "build/index.js", content: 'import { handler } from "./handler.js";\nimport { env } from "./env.js";\n' },
      { path: "build/server/chunks/_server.ts-B1x2y3.js", content: `const OPENAI_API_KEY = "${key}";\nexport { OPENAI_API_KEY };\n` },
      { path: "build/client/_app/immutable/nodes/2.Dx9.js", content: 'fetch("/api/chat", { method: "POST" });\n' },
    ];
    const result = scan(files, { gitTracked: new Set(files.filter((f) => !f.path.startsWith("build/") && f.path !== ".env").map((f) => f.path)) });
    expect(result.findings.filter((f) => f.severity === "critical")).toEqual([]);
    expect(result.findings.map((f) => f.file)).not.toContain("build/server/chunks/_server.ts-B1x2y3.js");
    expect(result.stats.kinds.build).toBe(1);
  });

  it("SvelteKit with adapter-node: a key that does reach build/client/ is still critical", () => {
    const key = fake.openai();
    expect(
      summary([
        pkg({ "@sveltejs/kit": "^2.0.0", "@sveltejs/adapter-node": "^5.0.0" }),
        { path: "build/client/_app/immutable/nodes/2.Dx9.js", content: `const k = "${key}";\n` },
      ]),
    ).toContain("critical hardcoded-secret build build/client/_app/immutable/nodes/2.Dx9.js");
  });

  it("Express + Vite (Replit): the esbuild server bundle gets the server warning, not a critical browser finding", () => {
    const key = fake.openai();
    const line = `var openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY || "${key}" });\n`;
    const files: SourceFile[] = [
      pkg(
        { express: "^4.21.0", react: "^18.3.0", "react-dom": "^18.3.0", openai: "^4.0.0", vite: "^5.4.0", esbuild: "^0.25.0" },
        {
          build: "vite build && esbuild server/index.ts --platform=node --packages=external --bundle --format=esm --outdir=dist",
          start: "NODE_ENV=production node dist/index.js",
        },
      ),
      { path: "server/routes.ts", content: `import OpenAI from "openai";\n${line}` },
      { path: "dist/index.js", content: `import OpenAI from "openai";\n${line}` },
      { path: "dist/public/index.html", content: '<!doctype html><script type="module" src="/assets/index-abc.js"></script>\n' },
      { path: "dist/public/assets/index-abc.js", content: 'fetch("/api/chat");\n' },
    ];
    // dist/ committed (no git information): both copies are server code with a warning.
    expect(summary(files).sort()).toEqual(["warning hardcoded-secret server dist/index.js", "warning hardcoded-secret server server/routes.ts"]);
    // dist/ ignored by git, as in Replit's template: the local build is not reported at all.
    expect(summary([...files, { path: ".gitignore", content: "node_modules\ndist\n.env\n" }])).toEqual(["warning hardcoded-secret server server/routes.ts"]);
  });

  it("React Router and Astro: build/server/ and dist/server/ are server code", () => {
    const line = `var openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY || "${fake.openai()}" });\n`;
    expect(
      summary([
        pkg({ "react-router": "^7.0.0", "@react-router/node": "^7.0.0", react: "^19.0.0", "react-dom": "^19.0.0", "@react-router/dev": "^7.0.0", vite: "^7.0.0" }),
        { path: "build/server/index.js", content: line },
        { path: "build/client/assets/entry.client-x.js", content: "console.log(1);\n" },
      ]),
    ).toEqual(["warning hardcoded-secret server build/server/index.js"]);
    expect(
      summary([pkg({ astro: "^5.0.0", "@astrojs/node": "^9.0.0" }), { path: "dist/server/entry.mjs", content: line }, { path: "dist/client/_astro/x.js", content: "console.log(1);\n" }]),
    ).toEqual(["warning hardcoded-secret server dist/server/entry.mjs"]);
  });
});
