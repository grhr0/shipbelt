# Security policy

## Reporting a vulnerability in shipbelt

If you find a security problem in shipbelt itself (the CLI, the GitHub Action or
the web app at https://shipbelt.jakubnowak.eu), please report it privately through
GitHub: **Security → Report a vulnerability** in this repository. Please don't open
a public issue for it.

You can expect a first answer within 7 days. Fixes are released as a new npm version
and noted in the release notes.

## Please never send real secrets

When you report a false positive or a missed detection, replace every real key with
a made-up one of the same shape. If you shared a real key by mistake, revoke it with
its provider right away: deleting the message does not make it safe again.

## Scope

shipbelt reads files and prints findings. It never sends your code or findings
anywhere: the CLI makes no network requests (apart from `npx` downloading it), and
the web app runs entirely in your browser under a Content Security Policy that
blocks all network connections. Reports of any way to break those promises are
especially welcome.
