# shipbelt

**A seatbelt for shipping vibecoded apps.** shipbelt finds leaked keys, open databases and
other launch-day security mistakes in apps built with Lovable, Bolt, v0, Replit, Cursor or
Claude Code, and explains each one in plain English or Polish, with a prompt you can paste
into your AI tool to fix it.

```bash
npx shipbelt                 # scan the current folder
npx shipbelt --demo          # try it on a built-in sample app (all keys are fake)
npx shipbelt --lang pl       # report in Polish
npx shipbelt --format html --out shipbelt-report.html
```

It runs seven checks that look for problems which have hurt real apps and can be detected
reliably:

| Check | What it looks for |
| --- | --- |
| `supabase-secret-key` | A Supabase key with full access (`sb_secret_…`, `service_role`) in code that reaches the browser |
| `hardcoded-secret` | Keys with a recognisable format written into code (OpenAI, Anthropic, Stripe, GitHub, AWS …) |
| `public-env-secret` | Secrets in variables that frameworks copy into browser code (`NEXT_PUBLIC_`, `VITE_` …) |
| `llm-key-in-browser` | An LLM API called straight from the browser with your key |
| `supabase-rls` | Tables created in migrations without Row Level Security, policies that let anyone change every row |
| `firebase-open-rules` | Firestore, Storage and Realtime Database rules that allow everyone |
| `env-file-exposed` | `.env` files with secrets that are committed to git or not covered by `.gitignore` |

Formats: `text`, `markdown`, `html`, `json`, `sarif`. Exit codes: `0` nothing at or above
`--fail-on` (default `critical`), `1` problems found, `2` the check could not run (bad option,
missing or unreadable folder, unwritable `--out` or an internal error). Run `shipbelt --help`
for every option, and `shipbelt --list-rules` for what each check looks for.

It scans your build output too (`dist/`, `build/`, `.next/static/` …), because that is what
visitors download; server bundles there count as server code. Files over 5 MB aren't read,
and one scan reads at most 20,000 files; every report says what it left out.

**Private by design.** shipbelt reads files on your machine and makes no network requests.
No telemetry, no account. Keys, passwords and other values that look random are masked in
reports.

**What it is not.** A pre-launch checklist that reads files, not a penetration test. A clean
report means these seven mistakes weren't found, not that the app is secure.

- Documentation, GitHub Action and sources: https://github.com/grhr0/shipbelt
- Po polsku: https://github.com/grhr0/shipbelt/blob/main/README.pl.md
- No terminal? Use the browser version: https://shipbelt.jakubnowak.eu

MIT © Jakub Nowak
