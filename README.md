<p align="center">
  <img src="apps/web/public/favicon.svg" width="72" height="72" alt="">
</p>

<h1 align="center">shipbelt</h1>

<p align="center">
  <strong>A seatbelt for shipping vibecoded apps.</strong><br>
  Finds leaked keys, open databases and other launch-day security mistakes in apps built with
  Lovable, Bolt, v0, Replit, Cursor or Claude Code — and explains each one in plain language,
  with a prompt you can paste into your AI tool to fix it.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/shipbelt"><img src="https://img.shields.io/npm/v/shipbelt" alt="npm version"></a>
  <a href="https://github.com/grhr0/shipbelt/actions/workflows/ci.yml"><img src="https://github.com/grhr0/shipbelt/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

<p align="center">
  <a href="https://shipbelt.jakubnowak.eu">Try it in your browser</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="README.pl.md">Po polsku</a>
</p>

---

AI tools make it easy to build an app in an afternoon. They also make the same few security
mistakes over and over: a secret key in the code that every visitor downloads, a database
table anyone can read, Firebase rules left in test mode. Those mistakes have exposed real
users' data (see [sources](#sources)).

shipbelt checks your project for exactly those mistakes before you launch. It is small on
purpose: seven checks that look for problems which have hurt real apps and can be detected
reliably, so you aren't buried in false alarms.

- **Plain language, in English or Polish.** Every finding says what it means, what could
  happen and how to fix it.
- **Fix it with your AI tool.** Each finding comes with ready-made prompts for Lovable, Bolt,
  v0 and Replit, and for Cursor, Claude Code and Copilot.
- **Replace the key.** For leaked secrets, shipbelt reminds you of the step people skip:
  deleting a key from code doesn't make it safe again.
- **Private by design.** Your code never leaves your machine. No telemetry, no network
  requests, no account.

## Quick start

In your project folder:

```bash
npx shipbelt
```

```text
✖ CRITICAL  Supabase secret key in browser code
    src/lib/supabaseAdmin.ts:6
    │ "eyJhbGc…DZX6",

    What it means
    src/lib/supabaseAdmin.ts contains a Supabase key with full access (service_role). …

    What could happen · How to fix it · Replace the key · Prompt for your AI tool
    …

✖ Found 6 critical problems and 2 warnings in 15 scanned files.
  Fix the critical problems before you launch or share the link.
```

Try it on the built-in sample project first (a small to-do app with one example of every
problem; all keys are fake):

```bash
npx shipbelt --demo
```

Get the full report, with prompts for every tool, as an HTML page:

```bash
npx shipbelt --format html --out shipbelt-report.html
```

Po polsku:

```bash
npx shipbelt --lang pl
```

shipbelt scans your source code **and your build output** (`dist/`, `build/`,
`.next/static/` and similar), because that is what visitors actually download. Run
`npm run build` first to check the real thing. Server bundles in those folders count as
server code, so a key in them gets at most a warning, not a critical problem:
`build/server/` and `dist/server/` (SvelteKit, React Router, Astro, Vite SSR), the `build/`
folder of SvelteKit's `adapter-node`, Remix and React Router (apart from what it serves to
browsers, such as `build/client/`), files that a `package.json` script runs with Node
(`node dist/index.js`, `node build`), the rest of a build folder that has a `client/` or
`browser/` folder with scripts or styles in it when there is also a `server/` folder or the
project uses SvelteKit, Astro, Angular SSR, Remix or React Router (or that keeps its browser
files in `public/`, in an Express, Fastify or Hono app), and the build output of a package
that is only a server. Files that a page of the build loads with `<script src>` or
`<link rel="modulepreload">` always count as browser code.

Files over 5 MB aren't read, and one scan reads at most 20,000 files (dependencies, caches
and images don't count). Every report names the files it skipped and says when it stopped
reading early, so a clean result is never mistaken for a complete one; for a bigger
project, scan your app's own folder. Neither changes the exit code.

### No terminal? Use the browser version

Open **[shipbelt.jakubnowak.eu](https://shipbelt.jakubnowak.eu)** and drop your project folder
or a ZIP (for example a GitHub “Download ZIP”). The scan runs entirely in your browser: the
page is not allowed to make any network connection, so nothing is uploaded.

### GitHub Action

```yaml
# .github/workflows/shipbelt.yml
name: shipbelt
on: [push, pull_request]
permissions:
  contents: read
  security-events: write # to show findings in the Security tab
  actions: read # only needed in private repositories
jobs:
  shipbelt:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
      - uses: grhr0/shipbelt@v0
        with:
          lang: en # or pl
          fail-on: critical # critical | warning | none
```

The job fails when shipbelt finds a critical problem, the report appears in the job summary,
and findings show up in **Security → Code scanning**. Code scanning in a **private**
repository needs GitHub Code Security (part of GitHub Advanced Security) and the
`actions: read` permission; without it, set `sarif: "false"` (the upload would otherwise only
end with a warning, and the job summary has the report either way).

`@v0` always points at the newest `0.x` release (each release moves it, pre-releases don't),
and the action runs the shipbelt version it was released with. To pin everything, use a release tag such as
`grhr0/shipbelt@v0.1.0`.

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Folder to scan, relative to the repository root |
| `lang` | `en` | Report language: `en` or `pl` |
| `fail-on` | `critical` | Fail the job at this level or above: `critical`, `warning` or `none` |
| `sarif` | `"true"` | Upload findings to code scanning (needs `security-events: write`; private repositories also need `actions: read` and GitHub Code Security) |
| `version` | the action's own | shipbelt version from npm, e.g. `0.1.0`, or `latest` |

Outputs: `exit-code` (`0` nothing at or above `fail-on`, `1` problems found, `2` the check
could not run, e.g. shipbelt couldn't be downloaded) and `sarif-file`.

## What it checks

| Check | Severity | What it looks for |
| --- | --- | --- |
| `supabase-secret-key` | critical / warning | A Supabase key with full access (`sb_secret_…` or a `service_role` key) in code that reaches the browser. It bypasses Row Level Security. The public anon/publishable key is fine and never flagged. |
| `hardcoded-secret` | critical / warning | Keys with a recognisable format written into code or config: OpenAI, Anthropic, OpenRouter, Groq, xAI, Google Gemini, Stripe secret keys, GitHub tokens, AWS access keys, SendGrid, Slack, Hugging Face, Replicate, Perplexity, Resend, private keys. |
| `public-env-secret` | critical / warning | Secrets in variables that frameworks copy into browser code (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `PUBLIC_` and others), and build settings that copy secret-looking variables there (Vite's `define` and `envPrefix`, Next.js `env`, Nuxt `runtimeConfig.public`, Expo `extra`). |
| `llm-key-in-browser` | critical / warning | An LLM API called straight from the browser (`dangerouslyAllowBrowser: true`, SDK clients such as `new GoogleGenAI({ apiKey })`, direct requests to provider APIs with a key), which hands your key to every visitor. An SDK client is reported when its key is written into the code or comes from a public variable; for the flag and direct requests, when it can't see where the key comes from (it may be one each user types in), it only warns. |
| `supabase-rls` | critical / warning | Tables created in migrations without Row Level Security (or with it turned off later), and policies that let anyone, or anyone who is logged in, change every row (`using (true)`, `auth.uid() is not null`), Storage policies included. |
| `firebase-open-rules` | critical / warning | Firestore, Storage and Realtime Database rules that allow everyone (`if true`, no condition, or test mode), including rules files that `firebase.json` points to. |
| `env-file-exposed` | critical / warning | `.env` files with secrets that are committed to git, or not covered by `.gitignore`, and example files (`.env.example`) that hold real keys. |

A check reports **critical** where the problem reaches users (browser code, a committed
file) and **warning** where it is less certain or less exposed (server-only code, tests, a
file git doesn't track yet). When shipbelt can't tell where a file's code runs (a Next.js
pages-router page or a shared module can run in the browser and on the server), a key
written in it is still critical, and the report says it couldn't tell whether the key
reaches the browser.

Each report also lists **things to check by hand** that no file scan can judge reliably:
whether users can see each other's data, whether API routes check who is calling, the
Supabase Security Advisor, vulnerable dependencies, prompt injection, headers and CORS.

## What shipbelt is not

shipbelt is a pre-launch checklist that reads files, not a penetration test. It doesn't run
your app, it can't see tables, policies or rules you created in the Supabase or Firebase
dashboard, and it can't tell whether your authorization logic is right. A clean report means
these seven mistakes weren't found, not that the app is secure.

To keep false alarms close to zero, it stays quiet where it would have to guess:

- It reads each file on its own. An AI API address in one file and the key sent to it from
  another (for example a constants file and an API helper) can go unnoticed;
  `public-env-secret` still warns about the key's public variable.
- Direct requests from the browser are recognised for OpenAI, Anthropic, Google Gemini,
  Azure OpenAI, Groq, OpenRouter, Mistral, DeepSeek, xAI and Perplexity. Other AI APIs are
  caught only when their key has a known format or its variable a secret-looking name.
- It reads the settings that copy variables into browser code in `vite.config`, `next.config`,
  `nuxt.config` and Expo's `app.config`, not in other build tools (for example webpack's
  `DefinePlugin` or your own build scripts).
- It knows many secret variable names and key formats, not all of them. In example files
  (`.env.example`) only values in a real key format count, not names alone.
- It recognises open access in its usual forms: `true` or a bare login check in Supabase
  policies, and `if true`, no condition or test mode in Firebase rules. A Firebase rule that
  only requires sign-in (`request.auth != null`) isn't reported, although anyone who can
  sign up passes it, and conditions such as `1 = 1` or Firestore helper functions such as
  `isSignedIn()` aren't evaluated.
- Direct requests to an AI API, and SDK clients such as `new GoogleGenAI({ apiKey })`, are
  checked only in code that it knows runs in the browser. In a file that can also run on
  the server, such as a Next.js pages-router page, they aren't reported; a key written into
  such a file is still critical (`hardcoded-secret`), and `public-env-secret` still warns
  about a key's public variable.

Without git information (in the browser version, or in a folder that isn't a git
repository) shipbelt can't see what is committed. It then judges `.env` files by
`.gitignore` alone: the ones in the scanned folder (or next to a scanned file) and those in
the folders above it, up to the folder you run shipbelt in. The browser version sees only
the folder you give it, so give it the project's top folder. shipbelt asks you to check a
`.env` file that `.gitignore` excludes but that holds keys in a real format: it may have
been committed before the rule was added. The CLI asks git only inside a repository, and
only a git from your `PATH`, never one inside the scanned repository or a `node_modules`
folder.

## Options

```
shipbelt [folder] [options]

  folder                Folder (or single file) to scan (default: the current one)
  --demo                Try it on a built-in sample app with fake keys
                        (implies --fail-on none)
  --lang en|pl          Report language (default: from your system, else English)
  --format <format>     text | markdown | html | json | sarif (default: text)
  --out <file>          Save the report to a file and print only a summary
  --fail-on <level>     Exit with code 1 on: critical | warning | none (default: critical)
  --rules <ids>         Run only these checks, comma-separated (see --list-rules)
  --list-rules          List the checks, with what each looks for, and exit
  --no-color            Plain output (also when NO_COLOR is set or the output isn't a terminal)
  --quiet               Print only the summary line
  --version, --help
```

Exit codes: `0` nothing at or above `--fail-on`, `1` problems found, `2` the check could not
run (bad option, missing or unreadable folder, unwritable `--out` or an internal error).

The JSON report has a stable shape, marked with the format identifier
`"schema": "https://github.com/grhr0/shipbelt/schema/report-v1"` (a name, not a file to
download; the shape is the `JsonReport` type in
[`packages/core/src/report/json.ts`](packages/core/src/report/json.ts)). The SARIF report is
SARIF 2.1.0, ready for GitHub code scanning. When a scan stops reading early, the JSON report
has `"truncated": true` and the SARIF report a warning notification. Every report is marked
as a shipbelt report (the text report by its title line), so saving one inside your project
doesn't change the next scan.

## Silencing a false alarm

shipbelt tries hard not to cry wolf, but you know your project better. To silence a finding:

```js
const demoKey = "…"; // shipbelt-ignore

// shipbelt-ignore-next-line
const anotherOne = "…";
```

In HTML, and in the markup of Vue, Svelte and Astro components, write
`<!-- shipbelt-ignore -->`, and among JSX children `{/* shipbelt-ignore */}`: any comment
with `shipbelt-ignore` on the finding's line works. On a line of 2,000 characters or more
(minified code), only a comment at the very end of the line counts, or
`shipbelt-ignore-next-line` on the line above.

Or skip whole files and folders with a `.shipbeltignore` file (same syntax as `.gitignore`).
Files it excludes aren't scanned, aren't listed as not checked and don't count toward the
20,000-file limit.

Please [open an issue](https://github.com/grhr0/shipbelt/issues) for false alarms that others
could hit too — with a made-up key, never a real one.

## Privacy

- The CLI reads files on your machine and makes no network requests.
- The web app runs in your browser under a Content Security Policy with
  `connect-src 'none'`: the page cannot send anything anywhere.
- Keys and passwords are masked in reports (`sk-proj-AbCd…WxYz`,
  `postgresql://postgres:****@…`): keys in a known format, long random tokens, passwords
  in URLs and values of settings with secret-sounding names, also when written as a
  fallback (`process.env.ADMIN_PASSWORD || "…"`) or a command-line flag (`--password …`,
  `curl -u user:…`). After these rules, anything else in an excerpt that looks random
  on its own is masked too: 12 or more characters that mix three of lower case, upper case,
  digits and symbols (a password with `.` or `:` in it included), or 20 or more letters and
  digits with high entropy. So hashes, UUIDs and base64 data are masked as well, and now and
  then a name with digits (`SignRSAPKCS1v15`, more often in Go). The rule text that Firebase
  findings quote is masked the same way. What reads like ordinary text still can't be told
  apart from it: a password made of words, a value with spaces, one shorter than 12
  characters (or shorter than 20 with only two kinds of characters, such as hex) and one
  split into pieces (`"…" + "…"`) or encoded (`\u0041…`, hex) can show up in an excerpt next
  to a finding, for example in a renamed constant of a minified bundle (`const Ye="…"`).
- No telemetry, no analytics, no accounts.

## Sources

The checks focus on mistakes documented in real incidents and research:

- [CVE-2025-48757](https://nvd.nist.gov/vuln/detail/CVE-2025-48757): insufficient Row Level
  Security in projects generated with Lovable (Lovable disputes it).
- [Wiz: exposed Moltbook database](https://wiz.io/blog/exposed-moltbook-database-reveals-millions-of-api-keys):
  a Supabase key in client-side JavaScript combined with missing Row Level Security.
- [Wiz: common security risks in vibe-coded apps](https://www.wiz.io/blog/common-security-risks-in-vibe-coded-apps).
- [Escape: vulnerabilities in 5,600+ apps built with vibe coding](https://escape.tech/blog/methodology-how-we-discovered-vulnerabilities-apps-built-with-vibe-coding/).
- [GitGuardian: The State of Secrets Sprawl 2026](https://blog.gitguardian.com/the-state-of-secrets-sprawl-2026/).
- [Supabase: API keys](https://supabase.com/docs/guides/api/api-keys) and
  [Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security).
- [Firebase: avoid insecure rules](https://firebase.google.com/docs/rules/insecure-rules).
- [Vite](https://vite.dev/guide/env-and-mode) and [Next.js](https://nextjs.org/docs/app/guides/environment-variables)
  on public environment variables.

## Contributing

Bug reports, false-alarm reports and new checks are welcome. See
[CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability in shipbelt itself, see
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © [Jakub Nowak](https://www.jakubnowak.eu)
