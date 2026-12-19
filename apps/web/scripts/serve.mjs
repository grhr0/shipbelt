#!/usr/bin/env node
/**
 * A tiny static server for the built site (dist/) that sends the same headers as
 * vercel.json, including the Content-Security-Policy, so the production page can be
 * tested locally exactly as it is deployed.
 *
 *   node scripts/serve.mjs [--port 4173]
 */
import { createReadStream, readFileSync, statSync } from "node:fs";
import { createServer } from "node:http";
import { extname, join, normalize, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
export const APP_DIR = resolve(here, "..");
export const DIST_DIR = join(APP_DIR, "dist");

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".webmanifest": "application/manifest+json",
};

/** Vercel `source` patterns used here are anchored path regexes like "/(.*)". */
function headerRules() {
  const config = JSON.parse(readFileSync(join(APP_DIR, "vercel.json"), "utf8"));
  return (config.headers ?? []).map((rule) => ({
    test: new RegExp(`^${rule.source}$`),
    headers: rule.headers,
  }));
}

/** The headers vercel.json gives a path, in order (later rules win, as on Vercel). */
export function headersFor(path, rules = headerRules()) {
  const out = {};
  for (const rule of rules) {
    if (!rule.test.test(path)) continue;
    for (const { key, value } of rule.headers) out[key] = value;
  }
  return out;
}

export function startServer({ root = DIST_DIR, port = 0, host = "127.0.0.1" } = {}) {
  const rules = headerRules();
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    let path = decodeURIComponent(url.pathname);
    if (path.endsWith("/")) path += "index.html";
    const file = normalize(join(root, path));
    if (!file.startsWith(root + sep)) {
      res.writeHead(403).end();
      return;
    }
    let target = file;
    try {
      if (!statSync(target).isFile()) throw new Error("not a file");
    } catch {
      // Unknown paths get the app (as a single-page site would); missing assets get 404.
      if (path.startsWith("/assets/")) {
        res.writeHead(404, headersFor(url.pathname, rules)).end("Not found");
        return;
      }
      target = join(root, "index.html");
    }
    res.writeHead(200, {
      ...headersFor(url.pathname, rules),
      "Content-Type": TYPES[extname(target)] ?? "application/octet-stream",
    });
    if (req.method === "HEAD") res.end();
    else createReadStream(target).pipe(res);
  });
  return new Promise((resolvePromise) => {
    server.listen(port, host, () => {
      const address = server.address();
      const origin = `http://${host}:${typeof address === "object" && address ? address.port : port}`;
      resolvePromise({ server, origin, close: () => new Promise((done) => server.close(() => done())) });
    });
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const i = process.argv.indexOf("--port");
  const port = i > 0 ? Number(process.argv[i + 1]) : 4173;
  const { origin } = await startServer({ port });
  console.log(`shipbelt web: serving dist/ with production headers at ${origin}`);
}
