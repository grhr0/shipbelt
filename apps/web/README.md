# shipbelt web app

The browser version of shipbelt, deployed at <https://shipbelt.jakubnowak.eu>. Drop a project
folder or a ZIP and get the same report as the CLI. Everything runs in the tab: files are read
and unpacked in a Web Worker, scanned with `@shipbelt/core`, and nothing is sent anywhere. The
page is served with `connect-src 'none'`, so it couldn't upload files even by mistake.

Vite + React + TypeScript; `@shipbelt/core` is compiled from source through the npm workspace.

```bash
npm run dev --workspace apps/web        # dev server
npm run build --workspace apps/web      # production build in apps/web/dist
node apps/web/scripts/serve.mjs         # serve dist/ with the production headers (vercel.json)
npm run e2e --workspace apps/web        # build, serve and test in Chromium (global Playwright)
```

`scripts/e2e.mjs` uses the globally installed Playwright (`npm i -g playwright` and
`npx playwright install chromium` if you don't have it). It checks the sample scan, ZIP and
folder uploads, drag and drop, the ZIP size limits, other archive formats, repeated findings
grouped on one card, the browser's Back button, language switching, report downloads (and that
they name the files that weren't checked), that no request leaves the local server and that
there are no console errors or CSP violations. Pass `--screenshots <dir>` to choose where the
screenshots go (default: `apps/web/test-results/screenshots`).

## Limits

- `node_modules`, `.git`, images, lock files and other skipped paths are filtered before
  anything is read (`shouldSkipPath` from `@shipbelt/core`).
- Files above 5 MB are skipped, at most 20,000 files are read, and at most 200 MB of text.
  The page and the downloaded reports name the files that weren't checked and say when
  reading stopped early, so a cut-off scan never looks clean. Files that a
  `.shipbeltignore` excludes aren't listed (the user left them out on purpose) and don't
  count toward the 20,000 files: a dropped folder's own `.shipbeltignore` is read before
  the rest of it, and for a chosen folder or a ZIP the scan worker reads them all first.
- ZIPs up to 300 MB. Sizes declared in the ZIP's directory are checked before unpacking, and
  an entry that unpacks to more than it declared is dropped (ZIP bomb protection).
- A single shared top-level folder (`my-app-main/`) is removed from paths.

## Deploying on Vercel

Create a project with **Root Directory** `apps/web` (keep "Include files outside the root
directory" on). `vercel.json` installs the whole workspace from the repository root
(`cd ../.. && npm ci`), builds with Vite into `dist/`, and sets the security headers for every
path: Content-Security-Policy, `X-Content-Type-Options`, `Referrer-Policy`,
`Permissions-Policy` and `Cross-Origin-Opener-Policy`.
