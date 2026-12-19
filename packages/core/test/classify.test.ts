import { describe, expect, it } from "vitest";
import { classifyFile, isEnvFile, leadingDirective, projectLayout, shouldSkipPath } from "../src/classify.js";
import type { SourceFile } from "../src/types.js";
import { NEXT_PKG, VITE_PKG } from "./helpers.js";

const pkg = (deps: Record<string, string>, path = "package.json"): SourceFile => ({ path, content: JSON.stringify({ dependencies: deps }) });
const EXPO_PKG = pkg({ expo: "^54.0.0", "expo-router": "^6.0.0", "react-native": "^0.81.0" });

function kindOf(path: string, content = "", project: SourceFile | SourceFile[] | null = VITE_PKG) {
  const others = project === null ? [] : Array.isArray(project) ? project : [project];
  const file = { path, content };
  return classifyFile(file, projectLayout([...others, file]));
}

describe("classifyFile", () => {
  it("treats src/ of a Vite app as browser code, including src/api/", () => {
    expect(kindOf("src/App.tsx")).toBe("client");
    expect(kindOf("src/api/openai.ts")).toBe("client");
  });
  it("recognises server code", () => {
    expect(kindOf("supabase/functions/hello/index.ts")).toBe("server");
    expect(kindOf("app/api/chat/route.ts", "", NEXT_PKG)).toBe("server");
    expect(kindOf("src/actions.ts", '"use server";\nexport async function a() {}', NEXT_PKG)).toBe("server");
    expect(kindOf("tailwind.config.ts")).toBe("server");
    expect(kindOf("supabase/migrations/001_init.sql")).toBe("server");
  });
  it("recognises client directives and build output", () => {
    expect(kindOf("components/Chat.tsx", '"use client";\nexport function Chat() {}', NEXT_PKG)).toBe("client");
    expect(kindOf("dist/assets/index-abc.js")).toBe("build");
    expect(kindOf(".next/static/chunks/main.js", "", NEXT_PKG)).toBe("build");
  });
  it("does not guess for Next.js files without a directive", () => {
    expect(kindOf("components/Header.tsx", "export function Header() {}", NEXT_PKG)).toBe("unknown");
  });
  it("recognises env files", () => {
    expect(kindOf(".env")).toBe("env");
    expect(kindOf("apps/web/.env.production.local")).toBe("env");
  });

  it("treats Expo Router API routes and middleware as server code, not app code", () => {
    expect(kindOf("app/api/chat+api.ts", "", EXPO_PKG)).toBe("server");
    expect(kindOf("app/(tabs)/stripe+api.tsx", "", EXPO_PKG)).toBe("server");
    expect(kindOf("app/+middleware.ts", "", EXPO_PKG)).toBe("server");
    expect(kindOf("app/index.tsx", "", EXPO_PKG)).toBe("client");
    expect(kindOf("app/api/client.ts", "", EXPO_PKG)).toBe("client");
  });

  it("reads `import \"server-only\"` and `import \"client-only\"`", () => {
    expect(kindOf("lib/stripe.ts", 'import "server-only";\nimport Stripe from "stripe";\n', NEXT_PKG)).toBe("server");
    expect(kindOf("lib/db.ts", "// Database\nimport { sql } from './x';\nimport 'server-only';\n", NEXT_PKG)).toBe("server");
    expect(kindOf("lib/chart.ts", 'import "client-only";\n', NEXT_PKG)).toBe("client");
    expect(kindOf("lib/notes.ts", '// import "server-only" was removed\nexport const a = 1;\n', NEXT_PKG)).toBe("unknown");
  });

  it("only counts tool configs at the top of a project as server code", () => {
    expect(kindOf("src/config/openai.config.ts")).toBe("client");
    expect(kindOf("postcss.config.mjs", "", NEXT_PKG)).toBe("server");
    expect(kindOf("apps/web/eslint.config.js", "", [pkg({ vite: "^7.0.0" }, "apps/web/package.json")])).toBe("server");
  });

  it("treats configs that can inline values into the bundle as unknown", () => {
    expect(kindOf("vite.config.ts")).toBe("unknown");
    expect(kindOf("next.config.mjs", "", NEXT_PKG)).toBe("unknown");
    expect(kindOf("app.config.ts", "", EXPO_PKG)).toBe("unknown");
  });

  it("only counts api/, functions/ and scripts/ at the top of a project as server folders", () => {
    expect(kindOf("lib/api/openai.ts", "", NEXT_PKG)).toBe("unknown");
    expect(kindOf("src/utils/functions/ai.ts", "", NEXT_PKG)).toBe("unknown");
    expect(kindOf("components/chat/api/client.ts", "", NEXT_PKG)).toBe("unknown");
    expect(kindOf("pages/api/chat.ts", "", NEXT_PKG)).toBe("server");
    expect(kindOf("src/app/api/chat/helpers.ts", "", NEXT_PKG)).toBe("server");
    expect(kindOf("api/chat.ts", "", NEXT_PKG)).toBe("server");
    expect(kindOf("scripts/seed.ts")).toBe("server");
    expect(kindOf("functions/src/index.ts", "", [VITE_PKG, pkg({ "firebase-functions": "^6.0.0" }, "functions/package.json")])).toBe("server");
    expect(kindOf("apps/api/src/index.ts", "", [pkg({ hono: "^4.0.0" }, "apps/api/package.json")])).toBe("server");
    expect(kindOf("src/server/db.ts", "", NEXT_PKG)).toBe("server");
  });

  it("keeps Next.js middleware at the project top, and a store's middleware.ts in browser code", () => {
    expect(kindOf("middleware.ts", "", NEXT_PKG)).toBe("server");
    expect(kindOf("src/middleware.ts", "", NEXT_PKG)).toBe("server");
    expect(kindOf("src/store/middleware.ts")).toBe("client");
  });

  it("treats files a page loads with <script src> as browser code, even in scripts/", () => {
    const page = (src: string, path = "index.html"): SourceFile => ({ path, content: `<!doctype html><body><script defer src="${src}"></script></body>` });
    expect(kindOf("scripts/app.js", "", page("scripts/app.js"))).toBe("client");
    expect(kindOf("site/js/app.js", "", page("./js/app.js?v=2", "site/index.html"))).toBe("client");
    expect(kindOf("public/vendor/chat.js", "", page("/vendor/chat.js"))).toBe("client");
    expect(kindOf("script.js", "", page("script.js"))).toBe("client");
    expect(kindOf("scripts/seed.js", "", [VITE_PKG, page("/src/main.tsx")])).toBe("server");
    expect(kindOf("scripts/app.js", "", page("https://cdn.example.com/scripts/app.js"))).toBe("server");
  });

  it("treats Astro's src/scripts/ as browser code", () => {
    expect(kindOf("src/scripts/chat.ts", "", pkg({ astro: "^5.0.0" }))).toBe("client");
  });

  it("treats Svelte and Vue components as browser code, except Nuxt server components", () => {
    expect(kindOf("src/routes/+page.svelte", "", pkg({ "@sveltejs/kit": "^2.0.0" }))).toBe("client");
    expect(kindOf("components/Chat.vue", "", pkg({ nuxt: "^4.0.0" }))).toBe("client");
    expect(kindOf("components/Stats.server.vue", "", pkg({ nuxt: "^4.0.0" }))).toBe("server");
  });

  it("recognises Vue CLI apps and the top-level entry files of single-page and mobile apps", () => {
    expect(kindOf("src/components/Chat.vue", "", pkg({ vue: "^3.0.0", "@vue/cli-service": "^5.0.0" }))).toBe("client");
    expect(kindOf("src/main.js", "", pkg({ vue: "^3.0.0", "@vue/cli-service": "^5.0.0" }))).toBe("client");
    expect(kindOf("App.js", "", pkg({ expo: "^54.0.0", "react-native": "^0.81.0" }))).toBe("client");
    expect(kindOf("index.tsx")).toBe("client");
    expect(kindOf("App.tsx")).toBe("client");
  });

  it("treats the build output of a server-only package as server code", () => {
    const api = pkg({ express: "^5.0.0", pg: "^8.0.0" });
    expect(kindOf("dist/index.js", "", api)).toBe("server");
    expect(kindOf("dist/public/app.js", "", api)).toBe("build");
    expect(kindOf("dist/index.js", "", pkg({ express: "^5.0.0", react: "^19.0.0", vite: "^7.0.0" }))).toBe("build");
    expect(kindOf("dist/index.js")).toBe("build");
  });
});

describe("classifyFile: server bundles in build output", () => {
  const file = (path: string): SourceFile => ({ path, content: "" });
  const withPkg = (deps: Record<string, string>, scripts: Record<string, string> = {}, dir = ""): SourceFile => ({
    path: dir ? `${dir}/package.json` : "package.json",
    content: JSON.stringify({ dependencies: deps, scripts }),
  });
  /** Kinds of `paths` when they are scanned together with `project`. */
  function kinds(project: SourceFile[], paths: string[]): Record<string, string> {
    const files = paths.map(file);
    const layout = projectLayout([...project, ...files]);
    return Object.fromEntries(files.map((f) => [f.path, classifyFile(f, layout)]));
  }

  it("SvelteKit with adapter-node: build/server/ and the files around build/client/ run on the server", () => {
    const sveltekit = withPkg({ "@sveltejs/kit": "^2.0.0", "@sveltejs/adapter-node": "^5.0.0", svelte: "^5.0.0", vite: "^7.0.0" });
    expect(
      kinds(
        [sveltekit],
        ["build/index.js", "build/handler.js", "build/server/index.js", "build/server/chunks/_server.ts-B1x2y3.js", "build/client/_app/immutable/nodes/2.Dx9.js", "build/prerendered/about.html"],
      ),
    ).toEqual({
      "build/index.js": "server",
      "build/handler.js": "server",
      "build/server/index.js": "server",
      "build/server/chunks/_server.ts-B1x2y3.js": "server",
      "build/client/_app/immutable/nodes/2.Dx9.js": "build",
      "build/prerendered/about.html": "build",
    });
    // The same layout without the adapter in package.json: build/client/ beside it is enough.
    const kit = withPkg({ "@sveltejs/kit": "^2.0.0", svelte: "^5.0.0" });
    expect(kinds([kit], ["build/handler.js", "build/client/_app/immutable/entry/app.js"])).toEqual({
      "build/handler.js": "server",
      "build/client/_app/immutable/entry/app.js": "build",
    });
  });

  it("SvelteKit with adapter-static: the whole build/ folder is browser code", () => {
    const kit = withPkg({ "@sveltejs/kit": "^2.0.0", "@sveltejs/adapter-static": "^3.0.0", svelte: "^5.0.0" });
    expect(kinds([kit], ["build/_app/immutable/nodes/0.js", "build/index.html", "build/service-worker.js"])).toEqual({
      "build/_app/immutable/nodes/0.js": "build",
      "build/index.html": "build",
      "build/service-worker.js": "build",
    });
  });

  it("Astro: dist/server/ of the Node adapter is server code, dist/client/ and static sites are browser code", () => {
    const astroNode = withPkg({ astro: "^5.0.0", "@astrojs/node": "^9.0.0" });
    expect(kinds([astroNode], ["dist/server/entry.mjs", "dist/server/chunks/pages/api.mjs", "dist/client/_astro/client.Bx1.js"])).toEqual({
      "dist/server/entry.mjs": "server",
      "dist/server/chunks/pages/api.mjs": "server",
      "dist/client/_astro/client.Bx1.js": "build",
    });
    expect(kinds([withPkg({ astro: "^5.0.0" })], ["dist/_astro/hoisted.Cx2.js", "dist/index.html"])).toEqual({
      "dist/_astro/hoisted.Cx2.js": "build",
      "dist/index.html": "build",
    });
  });

  it("React Router 7 and Remix: build/server/ (also its assets) and classic Remix's build/ are server code", () => {
    const reactRouter = withPkg({ "react-router": "^7.0.0", "@react-router/node": "^7.0.0", "@react-router/dev": "^7.0.0", react: "^19.0.0", vite: "^7.0.0" });
    expect(kinds([reactRouter], ["build/server/index.js", "build/server/assets/server-build-Dk2.js", "build/client/assets/entry.client-x.js"])).toEqual({
      "build/server/index.js": "server",
      "build/server/assets/server-build-Dk2.js": "server",
      "build/client/assets/entry.client-x.js": "build",
    });
    const remix = withPkg({ "@remix-run/node": "^2.0.0", "@remix-run/react": "^2.0.0", react: "^18.0.0" }, { start: "remix-serve ./build/index.js" });
    expect(kinds([remix], ["build/index.js", "public/build/_shared/chunk-ABC.js", "public/build/root-XYZ.js"])).toEqual({
      "build/index.js": "server",
      "public/build/_shared/chunk-ABC.js": "build",
      "public/build/root-XYZ.js": "build",
    });
  });

  it("Nuxt and Nitro: .output/server/ is server code, .output/public/ browser code", () => {
    const nuxt = withPkg({ nuxt: "^4.0.0" });
    expect(kinds([nuxt], [".output/server/index.mjs", ".output/server/chunks/build/server.mjs", ".output/public/_nuxt/entry.Bq1.js"])).toEqual({
      ".output/server/index.mjs": "server",
      ".output/server/chunks/build/server.mjs": "server",
      ".output/public/_nuxt/entry.Bq1.js": "build",
    });
  });

  it("Express + Vite (Replit): dist/index.js beside dist/public/, or run by a script, is server code", () => {
    const deps = { express: "^4.21.0", react: "^18.3.0", "react-dom": "^18.3.0", vite: "^5.4.0", esbuild: "^0.25.0" };
    const scripts = {
      dev: "NODE_ENV=development tsx server/index.ts",
      build: "vite build && esbuild server/index.ts --platform=node --packages=external --bundle --format=esm --outdir=dist",
      start: "NODE_ENV=production node dist/index.js",
    };
    expect(kinds([withPkg(deps, scripts)], ["dist/index.js", "dist/public/assets/index-abc.js", "dist/public/index.html"])).toEqual({
      "dist/index.js": "server",
      "dist/public/assets/index-abc.js": "build",
      "dist/public/index.html": "build",
    });
    // Either piece of evidence is enough on its own.
    expect(kinds([withPkg(deps)], ["dist/index.js", "dist/public/assets/index-abc.js"])["dist/index.js"]).toBe("server");
    expect(kinds([withPkg(deps, { start: "cross-env NODE_ENV=production node dist/index.js" })], ["dist/index.js"])["dist/index.js"]).toBe("server");
    expect(kinds([withPkg(deps, { start: "node --enable-source-maps build" })], ["build/index.js"])["build/index.js"]).toBe("server");
  });

  it("Angular SSR, Vite SSR and server folders: server/ inside or above the build folder is server code", () => {
    expect(kinds([withPkg({ "@angular/core": "^20.0.0", "@angular/ssr": "^20.0.0" })], ["dist/app/server/server.mjs", "dist/app/browser/main-X1.js"])).toEqual({
      "dist/app/server/server.mjs": "server",
      "dist/app/browser/main-X1.js": "build",
    });
    expect(kinds([VITE_PKG], ["server/dist/index.js", "server/dist/public/app.js", "dist/server/entry-server.js"])).toEqual({
      "server/dist/index.js": "server",
      "server/dist/public/app.js": "build",
      "dist/server/entry-server.js": "server",
    });
    expect(kinds([withPkg({ express: "^5.0.0", react: "^19.0.0" }, {}, "apps/api")], ["apps/api/dist/index.js"])["apps/api/dist/index.js"]).toBe("server");
  });

  // Final review of round 2: a client/ route folder of a static export is not a split build.
  it("keeps a file that a page of the build output loads as browser code, even beside a client/ folder", () => {
    const next = withPkg({ next: "^16.0.0", react: "^19.0.0" });
    const files: SourceFile[] = [
      next,
      { path: "out/index.html", content: '<html><body><script src="/chat-widget.js"></script></body></html>' },
      file("out/client/portal.html"),
      file("out/client/portal.txt"),
      file("out/chat-widget.js"),
    ];
    expect(classifyFile(file("out/chat-widget.js"), projectLayout(files))).toBe("build");
    const vite: SourceFile[] = [VITE_PKG, { path: "dist/index.html", content: '<script type="module" src="/index-abc.js"></script>' }, file("dist/client/logo.txt"), file("dist/index-abc.js")];
    expect(classifyFile(file("dist/index-abc.js"), projectLayout(vite))).toBe("build");
  });

  // Round 3: `/widget.js` on a sub-page means the top of the build folder, and a client/
  // folder of pages alone (a /client route) doesn't split a SvelteKit or Astro build.
  it("finds absolute page scripts from sub-pages and ignores client/ folders that hold only pages", () => {
    const astro = withPkg({ astro: "^5.0.0" });
    const sub: SourceFile[] = [astro, { path: "dist/about/index.html", content: '<script src="/widget.js"></script>' }, file("dist/client/index.html"), file("dist/widget.js")];
    expect(classifyFile(file("dist/widget.js"), projectLayout(sub))).toBe("build");
    const mono: SourceFile[] = [
      withPkg({ astro: "^5.0.0" }, {}, "apps/site"),
      { path: "apps/site/dist/docs/index.html", content: '<link rel="modulepreload" href="/chunk-A.js"><script src="/w.js?v=2"></script>' },
      file("apps/site/dist/client/app.js"),
      file("apps/site/dist/w.js"),
      file("apps/site/dist/chunk-A.js"),
    ];
    expect(classifyFile(file("apps/site/dist/w.js"), projectLayout(mono))).toBe("build");
    expect(classifyFile(file("apps/site/dist/chunk-A.js"), projectLayout(mono))).toBe("build");
    const kit = withPkg({ "@sveltejs/kit": "^2.0.0" });
    expect(kinds([kit], ["build/client/index.html", "build/service-worker.js", "build/_app/immutable/entry/start.js"])).toEqual({
      "build/client/index.html": "build",
      "build/service-worker.js": "build",
      "build/_app/immutable/entry/start.js": "build",
    });
    // A real browser half (scripts in build/client/) still makes the rest server output.
    expect(kinds([kit], ["build/client/_app/immutable/start.js", "build/index.js"])["build/index.js"]).toBe("server");
  });

  it("keeps browser bundles as build output when nothing points to a server", () => {
    expect(kinds([VITE_PKG], ["dist/assets/index-abc.js", "dist/index.html", "dist/sw.js", "dist/registerSW.js"])).toEqual({
      "dist/assets/index-abc.js": "build",
      "dist/index.html": "build",
      "dist/sw.js": "build",
      "dist/registerSW.js": "build",
    });
    const cra = withPkg({ react: "^18.0.0", "react-scripts": "^5.0.0" });
    expect(kinds([cra], ["build/static/js/main.abc.js", "build/service-worker.js", "build/index.html"])).toEqual({
      "build/static/js/main.abc.js": "build",
      "build/service-worker.js": "build",
      "build/index.html": "build",
    });
    expect(kinds([NEXT_PKG], ["out/_next/static/chunks/app.js", "out/index.html"])).toEqual({ "out/_next/static/chunks/app.js": "build", "out/index.html": "build" });
    // A public/ folder inside dist/ means a server only when the package uses a server framework.
    const webpack = withPkg({ react: "^19.0.0", webpack: "^5.0.0" });
    expect(kinds([webpack], ["dist/main.js", "dist/public/logo.js"])["dist/main.js"]).toBe("build");
    // Scripts that build or preview the app don't make its output server code.
    const scripts = withPkg({ react: "^19.0.0", vite: "^7.0.0" }, { build: "vite build", preview: "vite preview --outDir dist", serve: "bun run build", go: "node --run build" });
    expect(kinds([scripts], ["dist/index.js", "build/index.js"])).toEqual({ "dist/index.js": "build", "build/index.js": "build" });
  });
});

describe("leadingDirective", () => {
  it("finds the directive after whitespace and comments", () => {
    expect(leadingDirective('"use client";')).toBe("client");
    expect(leadingDirective("\uFEFF// a\n/* b */\n  'use server'\n")).toBe("server");
    expect(leadingDirective("/* a */ /* b */\n// c\n\"use client\"")).toBe("client");
    expect(leadingDirective('import x from "y";\n"use client";')).toBeUndefined();
    expect(leadingDirective("/* never closed")).toBeUndefined();
    expect(leadingDirective('// "use client"')).toBeUndefined();
  });

  it("takes linear time on files that start with many block comments (CSS banners, vendored libraries)", () => {
    const css = "/* ====== */\n/* Reset */\n/* ====== */\nbody { margin: 0 }\n".repeat(5000);
    const stacked = "/* a */\n".repeat(20000) + "body{}";
    const started = performance.now();
    for (const path of ["src/styles/global.css", "public/vendor/lib.js", "src/lib.js"]) {
      kindOf(path, css);
      kindOf(path, stacked);
    }
    expect(leadingDirective(stacked)).toBeUndefined();
    expect(performance.now() - started).toBeLessThan(500);
  });
});

describe("isEnvFile", () => {
  it("leaves structured files named like .env to the code and config checks", () => {
    expect(isEnvFile(".env")).toBe(true);
    expect(isEnvFile("apps/api/.env.production")).toBe(true);
    expect(isEnvFile("production.env")).toBe(true);
    expect(isEnvFile("functions/.env.yaml")).toBe(false);
    expect(isEnvFile(".env.json")).toBe(false);
    expect(isEnvFile("src/.env.d.ts")).toBe(false);
  });
});

describe("shouldSkipPath", () => {
  it("skips dependencies, caches and binaries but keeps client build output", () => {
    expect(shouldSkipPath("node_modules/a/index.js")).toBe(true);
    expect(shouldSkipPath(".next/server/app/page.js")).toBe(true);
    expect(shouldSkipPath(".next/static/chunks/app.js")).toBe(false);
    expect(shouldSkipPath("public/logo.png")).toBe(true);
    expect(shouldSkipPath("pnpm-lock.yaml")).toBe(true);
    expect(shouldSkipPath("src/index.ts")).toBe(false);
  });

  it("skips Python packages whatever the virtual environment is called", () => {
    expect(shouldSkipPath("env/lib/python3.12/site-packages/requests/api.py")).toBe(true);
    expect(shouldSkipPath(".env/Lib/site-packages/stripe/__init__.py")).toBe(true);
    expect(shouldSkipPath("src/env/index.ts")).toBe(false);
    expect(shouldSkipPath(".env")).toBe(false);
  });
});
