# Contributing to shipbelt

Thanks for helping! shipbelt has one promise above all: **almost no false alarms**.
People who use it are often not security experts, and a tool that cries wolf teaches
them to ignore it. A new check is welcome when it finds a problem that has hurt real
apps and can be detected reliably by reading files.

## Setup

```bash
git clone https://github.com/grhr0/shipbelt
cd shipbelt
npm install
npm test
```

Node 22 or newer is needed for development (the published CLI runs on Node 20+).

| Command | What it does |
| --- | --- |
| `npm test` | Unit tests (vitest) for the engine, rules, reports and CLI |
| `npm run typecheck` | TypeScript checks for every package |
| `npm run build` | Builds the CLI (`packages/cli/dist`) and the web app (`apps/web/dist`) |
| `npm run dogfood` | Runs the built CLI on the vulnerable sample project and on its clean twin |
| `npm run e2e --workspace apps/web` | Browser test of the web app |

## How the code is organised

- `packages/core` – the engine. Pure TypeScript with no Node or browser APIs: files in,
  findings out. The CLI and the web app both use it.
  - `src/rules/` – one file per check, with its texts in English and Polish and its
    prompts for AI tools.
  - `src/sample/` – the sample project **TaskNest** with one deliberate example of each
    problem, and its clean twin.
  - `src/report/` – text, Markdown, HTML, JSON and SARIF reports.
- `packages/cli` – the `shipbelt` command (published to npm).
- `apps/web` – the browser version at https://shipbelt.jakubnowak.eu.
- `action.yml` – the GitHub Action.

## Adding or changing a check

1. Write the rule in `packages/core/src/rules/<id>.ts` and register it in
   `packages/core/src/rules/index.ts`. `supabase-secret-key.ts` is a good template.
   Besides the texts of each finding, a rule needs a `summary` (`title` and
   `description`): what the check looks for and when it is critical, in words true for
   every finding it can report. `--list-rules`, the SARIF rule metadata and the "check
   didn't finish" line use it.
2. Add tests in `packages/core/test/<id>.test.ts` with **both** detections and
   look-alikes that must stay quiet. The look-alikes matter more.
3. Add an example to the sample project in `packages/core/src/sample/files/<id>.ts`,
   and a line to the web app's "What it checks" list (`apps/web/src/i18n.ts`, a test
   keeps it in step with the rules).
4. Write every text in English and Polish. Explain the problem to someone who has
   never heard of it, say what could actually happen (link a real incident or official
   documentation in `references`), and give steps they can follow.
5. Facts and numbers need a source you have read. No invented statistics.

### Never commit a real-looking secret

Not even a fake one. Secret scanners (GitHub push protection, shipbelt itself) can't
tell it is fake, and neither can a reader. Build fake keys at run time with
`createFake()` and `k()` from `packages/core/src/sample/fake.ts`. A test fails if any
file in the repository contains a complete key-shaped string: sources, tests, scripts,
workflows and docs alike. Only what git ignores (`node_modules`, `dist`, local `.env`
files …) is left out.

## Releasing

1. Set the new version everywhere it appears:
   - `version` in `packages/core/package.json`, `packages/cli/package.json` and
     `apps/web/package.json`;
   - the exact `@shipbelt/core` version that `packages/cli/package.json`
     (`devDependencies`) and `apps/web/package.json` (`dependencies`) depend on. If it
     differs from the core's own version, npm looks for `@shipbelt/core` on the registry,
     where it doesn't exist, and fails;
   - `VERSION` in `packages/core/src/version.ts`.

   Then run `npm install` so that `package-lock.json` follows. `npm test` checks that all
   of these match. Merge to `main`.
2. Publish a GitHub release with the tag `vX.Y.Z` on that commit. A pre-release (marked
   as one on GitHub, or a version with a suffix such as `0.2.0-beta.1`) goes to npm with
   the dist-tag `next` and doesn't move `v0`.
3. `.github/workflows/release.yml` tests the code, packs the package (its `prepack`
   script builds `dist/`), checks that the package holds a working `dist/cli.js`,
   publishes it to npm (once you approve it, see step 4) and moves the major tag (`v0`)
   to the release, so `uses: grhr0/shipbelt@v0` gets it. The Action runs the CLI version
   it was released with, so the tag and the checks always match.
4. Approve the publish: in Actions, open the Release run, click **Review deployments**,
   tick `npm` and click **Approve and deploy**. npm then publishes the package by itself,
   with no token and without you logging in (trusted publishing). Automatic publishing
   can't be tested any earlier: the first real test is the first release after `0.1.0`,
   such as `0.1.1`. If something in the setup doesn't match, the publish step fails and
   nothing is released: nothing reaches npm and `v0` doesn't move.

**The very first release** can't use the workflow alone: npm only lets you set up
trusted publishing for a package that already exists. Publish `0.1.0` by hand once from
a clean checkout of the release commit: run `npm ci`, then
`npm publish --workspace packages/cli --access public` (with 2FA), or
`npx npm@11 stage publish --workspace packages/cli --access public` and approve it on
npmjs.com (`npm stage` needs npm 11; Node 22 comes with npm 10). The package's `prepack`
script builds `dist/` first; if in doubt, check that
`npm pack --dry-run --workspace packages/cli` lists `dist/cli.js`. Then add the trusted
publisher on npmjs.com (package `shipbelt` → Settings → Trusted publishing: GitHub
Actions, `grhr0/shipbelt`, workflow `release.yml`, environment `npm`), create the
environment `npm` in the repository's settings on GitHub (Settings → Environments) with
required reviewers, so that no release reaches npm without an approval, and publish the
GitHub release. The workflow sees that the version is already on npm and only moves `v0`.

## Pull requests

- Keep changes focused and describe the problem they solve.
- `npm test`, `npm run typecheck` and `npm run dogfood` must pass.
- For a new check, include in the PR description a source showing that the problem
  happens in real projects.
