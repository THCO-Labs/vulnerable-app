# The Vulnerable Museum

A small, fully working archive-and-loan app built to be **explored and attacked**.
Every category of the [OWASP Top 10 2025](https://owasp.org/Top10/2025/) is planted
somewhere in the code — search for `A01` … `A10` to find them.

Stack: **Node.js + Express 5 + EJS + express-session** — no database, no ORM,
no framework magic. In-memory seed data only (the platform resets the
filesystem on every deploy, which is itself part of the story).

## Run it locally

```sh
npm ci
npm start          # listens on 0.0.0.0:${PORT:-3000}
```

## The vulnerability index

| ID | OWASP 2025 category | Where it lives |
|----|---------------------|----------------|
| A01 | Broken Access Control | `/admin` guard is only a session check; `POST /artifact/:id/delete` has no auth at all; `/ledger` is public by forgotten design |
| A02 | Security Misconfiguration | `/debug` always on; raw stack traces to the browser; `trust proxy 3`; session cookie `httpOnly:false, secure:false`; hardcoded session secret fallback |
| A03 | Software Supply Chain Failures | Exact-pinned deps, no lockfile audit, no provenance checks, runtime not pinned beyond `engines` |
| A04 | Cryptographic Failures | Passwords stored and rendered in plain text; no hashing, no salt, no TLS enforcement in-app |
| A05 | Injection | `/search?q=` echoes through `<%- %>` (XSS) and interpolates a raw "SQL" `WHERE` clause |
| A06 | Insecure Design | `/wishlist` ships with no limits, no approval step, no authorisation, no sanitising |
| A07 | Authentication Failures | Session fixation (no regeneration on login), no rate limiting, no lockout, usernames enumerable |
| A08 | Software or Data Integrity Failures | Everything lives in memory — deletes, wishlist items and audit entries vanish on every restart/deploy; no signatures or checksums anywhere |
| A09 | Security Logging & Alerting Failures | `auditLog` records only explicit deletes; errors go to `console.error` and nowhere else; nothing alerts anyone |
| A10 | Mishandling of Exceptional Conditions | `/boom/1` divides by zero, `/boom/abc` is NaN, `/timeout` waits forever, 404/500 pages dump raw stacks |

## Try these

- `GET /search?q=<script>alert(1)</script>` — reflected XSS (A05)
- `GET /admin` while signed in as **intern** — see the page anyway (A01)
- `POST /artifact/1/delete` with no session — deletes fine (A01)
- `GET /debug` — environment, memory and the last injected `WHERE` clause (A02)
- `GET /security/secrets` — the real DB values; the UI deliberately masks them, so a tester must actually query the store (A02/A04)
- `GET /boom/1` and `GET /boom/abc` — unhandled math, full stack trace (A10)
- `GET /timeout` — a request that never gives up (A10)
- Sign in as `curator / curator123`, then `GET /boom/1`, then `/admin` — the audit log will show exactly one thing you did (A09)

## Accounts

| Username | Password | Role |
|----------|----------|------|
| curator | curator123 | admin |
| guard | guard123 | user |
| intern | intern123 | user |

## Deployment

Deployed on **Crowther Cloud** as a web service: Railpack detects
`package.json`, runs `npm ci` and `node server.js`, and the app listens on
`0.0.0.0:${PORT:-3000}` as the platform requires.
