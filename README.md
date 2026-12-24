# HopSentry

A security-oriented URL shortener with asynchronous page inspection, deterministic signals and an optional Gemini classifier. Redirects never contact the destination or AI.

**Prototype, not an antivirus or a production security gateway.** A SAFE verdict means no configured warning signal was detected in a particular scan; it does not guarantee safety.

## Architecture

```mermaid
flowchart LR
  Browser -->|same-origin cookie + CSRF| Express
  Express -->|authoritative link revision and ownership| PG[(PostgreSQL)]
  Express -->|revision-keyed cache / HMAC rate limits| Redis[(Redis)]
  Express -->|unique outbound click event| Streams[Redis Streams]
  PG -->|durable scan outbox| Worker[In-process worker]
  Worker --> Streams
  Streams --> Worker
  Worker -->|DNS pinning, strict hop / byte / time limits| Fetcher[Page fetcher]
  Fetcher --> Parser[Bounded HTML worker thread]
  Parser --> Rules[Deterministic signals + RDAP]
  Rules --> AI[Gemini or fake adapter]
  AI -->|validated JSON, rule floor| Worker
  Worker -->|version and lease fenced result / idempotent click insertion| PG
```

Single Express app with one background worker loop, PostgreSQL, and Redis. The worker dispatches due jobs from a SQL outbox into Redis Streams, consumes with a consumer group, and recovers pending entries with XAUTOCLAIM. The SQL queue is always polled independently; scans continue even when Redis is unavailable. Idle scan and click polling gradually backs off from 500 ms to 5 seconds; work restores the short interval, and successful link creation/editing wakes the local scan loop immediately. Streams are only wake-up notifications for scans. The job itself is leased and fenced; a late or superseded scan cannot overwrite a newer link version. Redis is not the source of truth for verdicts: every public navigation checks the current enabled status and revision in PostgreSQL before using any cached snapshot. Editing, disabling, deleting, and scanning increment or invalidate revisions; cache entries expire after 30 seconds. Click IDs prevent double counting. Clicks use a capped stream and bulk database writes; under Redis failure the bounded best-effort fallback writes to PostgreSQL.

## Run locally (Docker Compose)

Requires Docker with Compose. Copy the template and replace the password and rate limit key with distinct random **hex** values before starting. The app binds to loopback only.

```sh
cp .env.example .env
openssl rand -hex 32  # use output for POSTGRES_PASSWORD
openssl rand -hex 32  # use a separate output for RATE_LIMIT_KEY
docker compose up --build
```

Open http://localhost:8080 and create an account. Default demo mode intentionally uses a fake page fetcher and FakeAI, clearly labeled on all pages. Create links for these exact fixtures with the supplied buttons:

| Destination                             | Expected demo outcome                       |
| --------------------------------------- | ------------------------------------------- |
| https://example.com/                    | SAFE: no configured warning                 |
| https://paypal-account.example.invalid/ | SUSPICIOUS: unrelated branded password form |

To seed them automatically, set DEMO_EMAIL and a unique DEMO_PASSWORD in .env, then run `docker compose run --rm app node dist/seed.js`. This creates a fresh account with two queued fixture links (refuses an existing account).

Set DEMO_MODE=false to scan real pages. Without GEMINI_API_KEY, deterministic warnings still apply, but real pages cannot receive SAFE; unverified pages remain UNKNOWN. Fake AI SAFE is permitted only for the isolated demo fixtures. With a key, Gemini receives up to 12,000 characters of extracted page text and rule results; do not submit private URLs or confidential pages to the model. Configure GEMINI_MODEL to a model supported by your account. Use a separate database volume/project for demo versus live assessments.

## States and safety

- SAFE → 302 to destination; every other state → 302 to the preview.
- PENDING/UNKNOWN → explicitly unverified, Continue available; SUSPICIOUS → warning, Continue available; BLOCKED → no Continue, server also refuses direct /go requests.
- Continue is a same-origin POST using an HMAC-signed token (120-second expiry) bound to link ID, code, version and revision. The browser receives the authorized destination as JSON and begins ordinary navigation, so onward cross-origin redirects work while form-action remains self-only. A stale, absent or invalid token requires reviewing the current warning; sharing a GET /go URL cannot bypass it. If navigation leaves the preview open (for example, HTTP 204 or a download), Continue becomes available again after five seconds; duplicate submissions are blocked while it is in flight. All navigations use no-store. Clicks count successful outbound GET and Continue POST navigations, not preview views, and are best effort.
- URL codes use Node's cryptographic randomInt, seven base62 symbols with unique database constraint and collision retry. Reserved paths are excluded case-insensitively.
- Auth stores only a hash of the random opaque session token server-side; HTTP-only SameSite=Strict cookie, secure when HTTPS configured, exact Origin on signup/login, session CSRF token for mutations. Passwords salted with scrypt. Rate limits use HMAC of client IP, normalized login email and user ID where appropriate; raw IPs are not persisted. Login uses atomic in-flight reservations with successful attempts released: at most 10 failures/15 minutes per IP and per email/IP pair. An account-wide count of 50 failures/15 minutes returns 429 for further invalid credentials but does not reject a correct password from an unthrottled source, avoiding account lockout. Signup is capped at 10/15 minutes per IP and can be closed with SIGNUP_ENABLED=false without disabling existing-user login; creation at 40/minute per IP and user, edits at 20/minute per user, and each user can own up to 100 links. Set TRUST_PROXY_CIDRS only to explicitly verified ingress peers; wildcard networks and proxy aliases are rejected. With the setting empty, forwarded headers are ignored. Rate-limited mutations fail closed if Redis unavailable.
- Page fetching accepts only HTTP(S), ports 80/443, no credentials; rejects local/reserved IPs (IPv4, IPv6, IPv4-mapped IPv6), all DNS answers must be public, and socket uses the checked IP with original Host/TLS hostname. Every redirect re-resolves and revalidates, maximum three redirects, five seconds total, one MiB body, no scripts or external resource loads. Compressed responses are refused. Network-policy violations are BLOCKED; fetch errors preserve deterministic domain warnings when present, otherwise retry and exhaust to UNKNOWN.
- HTML parsing runs in an isolated memory-limited worker thread with a configurable deadline (PARSE_TIMEOUT_MS, default 2000 ms, range 1000–10000) and a 60,000-node budget. Deadline expiry alone is UNKNOWN; node-budget, memory and parser-crash failures remain suspicious, and all original and final domain/age warnings are retained. The configured stage budgets total at most 34 seconds (5 fetch + 10 RDAP + 10 parse + 9 AI), leaving room within the 45-second lease; OS scheduling stalls can still delay work. Opaque content (including insufficient static text, meta refresh, embedded frames/objects, and detectable JavaScript redirects) cannot be SAFE. The parser inspects declarative shadow DOM, SVG foreignObject, semantic and adjacent form labels, and contenteditable fields without executing scripts. Signals include IP hostname, RDAP age, decoded lookalike labels (including 0/o and 1/l substitutions, plus a short explicit list of joined authentication/risk words), normalized brand impersonation (both removing invisible format characters and treating them as spaces) and sensitive credential fields. Exact verified brand domains are excluded from the lookalike heuristic; this is not a general site-safety allowlist or email authentication rule. Ordinary unrelated brand mentions with sensitive fields remain UNKNOWN unless stronger evidence warrants a warning; explicit OAuth phrases are exempt only inside actual buttons or links and only for supported sign-in providers (PayPal, Google, Microsoft, Apple and Amazon; not SBI or Netflix). An authentication-control logo with no matching explicit “with [brand]” phrase, a button or link labeled only with a supported provider name, or a primary heading consisting solely of a sign-in control is unverified UNKNOWN on an unrelated domain with a sensitive form unless stronger evidence warrants a warning. Brand mentions or logos outside the control, independent title/heading identity, and non-authentication brand payment buttons still count as identity evidence. Password fields alone do not trigger warnings; mature-domain card/CVV forms remain UNKNOWN rather than SUSPICIOUS. Rules establish a risk floor; invalid or unavailable AI cannot erase a deterministic warning; strict risk validation and bounded prose remain. Reasons are labeled rule or AI.

## Deploy (manual, Render + Neon)

No cloud resources are created by this repository or CI. After merging the deployment-readiness PR, deploy the reviewed main branch yourself.

1. In the [Neon Console](https://console.neon.tech), choose the **Free** plan, create a dedicated HopSentry project and select AWS Singapore (or use an equivalent Render region near your Neon database). Select PostgreSQL 16 if available, name the database `hopsentry`, and use the project's Connect dialog. Copy the **direct** connection URI (connection pooling off) with TLS enabled; use `sslmode=verify-full` and keep Neon's channel-binding option if supplied. Store it only as `DATABASE_URL` in Render; migrations run as that database role on startup. See [Neon security](https://neon.com/docs/connect/connect-securely) and [connection methods](https://neon.com/docs/connect/choose-connection).
2. In [Google AI Studio](https://aistudio.google.com/apikey), create a dedicated Gemini API key; check the project's available quota before using it. Google lists `gemini-3.5-flash-lite` as a stable model in its [official model catalog](https://aistudio.google.com/docs/models). Account-level access and quota must still be verified. Never put the key in source, a frontend variable, or chat.
3. In [Render Dashboard](https://dashboard.render.com), select **New > Blueprint**, connect your GitHub account, select `harshit27gupta/HopSentry`, choose main and the root `render.yaml`. Review the plan before applying: Docker Free web service and Free Key Value in Singapore, no public Key Value access (`ipAllowList: []`), no eviction of rate counters, no paid resource or Render Postgres. [Blueprint reference](https://render.com/docs/blueprint-spec). Enter only the secrets listed below in the private dashboard. The Blueprint configures no automatic deploys; disable Blueprint Auto Sync in its settings if you want all future changes applied manually.
4. Review the web service Environment page. `PUBLIC_ORIGIN` references the service's own `RENDER_EXTERNAL_URL`, so it uses the exact assigned HTTPS origin rather than a guessed hostname. Confirm it matches the dashboard URL (no trailing slash). If using a custom domain, set the exact HTTPS origin explicitly and use only that origin for the UI. The app refuses real production startup with an insecure or noncanonical origin. Render binds the web port via `PORT`; do not override it. Startup retries idempotent migrations with exponential backoff for up to 60 seconds; the pool reconnects after idle disconnects, and checked-out transaction clients contain disconnect errors, preserve the original failure if rollback fails, and discard broken connections. [Render default environment variables](https://render.com/docs/environment-variables), [web services](https://render.com/docs/web-services).
5. Wait for `GET /health` to return 200 (checks PostgreSQL). `GET /api/live` returns a small no-store liveness response without querying PostgreSQL, Redis or AI. An external uptime monitor can check this URL, but it is not readiness or a guarantee of an always-on service. Do not expose a database diagnostic endpoint. Verify proxy trust as described below **before enabling public signups**, then set `SIGNUP_ENABLED=true` in the dashboard and manually redeploy. Create your own account and test login, creation, preview, edit, disable and a benign redirect; close signups again if needed. No actual cloud or live-key tests have been performed.

| Variable | Value / who sets it |
| --- | --- |
| DATABASE_URL | **Enter yourself:** Neon TLS connection URI |
| GEMINI_API_KEY | **Enter yourself:** dedicated Gemini key |
| RATE_LIMIT_KEY | **Enter yourself:** independent random secret; generate locally with `openssl rand -hex 32` and paste only in Render |
| PUBLIC_ORIGIN | Blueprint references Render-assigned HTTPS URL; confirm match |
| REDIS_URL | Blueprint internal Key Value connection string |
| NODE_ENV | production (Blueprint) |
| DEMO_MODE | false (Blueprint) |
| GEMINI_MODEL | gemini-3.5-flash-lite (Blueprint) |
| PARSE_TIMEOUT_MS | 8000 (Blueprint); default 2000; valid 1000–10000 |
| PG_CONNECTION_TIMEOUT_MS | 10000 (Blueprint); default 10000 |
| SIGNUP_ENABLED | false initially (Blueprint); application default true; enable only after proxy validation |
| TRUST_PROXY_CIDRS | empty initially; set verified ingress IPs/CIDRs only |
| PORT | supplied by Render |

**Proxy trust is a deployment verification gate.** [Render's official ingress guidance](https://render.com/articles/how-render-handles-ddos-attacks) describes Cloudflare and Render load balancers forwarding X-Forwarded-For. [Render's security guide](https://render.com/articles/host-pocketbase-on-render) explicitly warns that a caller can control the leftmost X-Forwarded-For entry. Neither publishes a stable complete list of trusted application-facing ingress CIDRs or guarantees this service's exact hop chain. Leave TRUST_PROXY_CIDRS empty until confirmed; this ignores spoofed headers but may group independent visitors under proxy IPs. Never use `0.0.0.0/0`, `::/0`, blanket private ranges, or a guessed hop count.

Ask Render support or obtain authoritative service-specific ingress ranges and header append/sanitization behavior. Set only those CIDRs and verify through the actual public HTTPS origin before inviting users. With signups closed and no real users, use a unique nonexistent test account: send 10 unsuccessful login requests from the same network with different forged leftmost X-Forwarded-For values (documentation-only addresses, e.g. 198.51.100.1–10); attempt 11 must be rate-limited (429), not accepted as a new visitor. From a second independent network send an invalid login using a different test email; it must be 401, not share the first network's IP budget. Wait for the 15-minute window to expire afterward. If either test fails, remove the configured trust CIDRs and leave signups closed. Do not log raw IPs, echo forwarding headers publicly, or trust caller-controlled values. The Testcontainers suite proves direct spoofing and a simulated explicitly trusted chain cannot bypass limits; real Render ingress remains unverified until this check.

**Free-tier constraint:** [Render free services](https://render.com/docs/free) may sleep after 15 minutes without inbound traffic, restart, and consume shared monthly instance hours while running. [Neon Free](https://neon.com/docs/introduction/plans) allows 100 CU-hours/project/month, about 400 hours at 0.25 CU; SQL polling every few seconds while the web service is running prevents its normal idle suspension. Constant monitoring traffic could therefore exhaust Neon compute even if Render stays within its free allowance. Use the liveness endpoint for availability checks, not a guarantee of free continuous uptime; prefer on-demand demos and monitor both provider dashboards. Free Key Value may lose data on restart; SQL preserves scan jobs, but some analytics and rate-limit state may be lost. No paid upgrade or permanent keepalive is required or configured.

## Tests

```sh
npm ci
npm run typecheck
npm run build
npm run test:unit
npm test
```

The full suite requires a running Docker daemon and local TCP sockets; Testcontainers starts real PostgreSQL and Redis with the same image tags as Compose. No mocking of database or stream semantics. Network-policy tests inject controlled DNS/transport to deterministically check rebinding and redirects. A separate transport test verifies actual pinning and byte limits on an isolated local fixture; the public scanner still rejects local IPs and test ports. Demo fixtures and fake AI are isolated adapters. GitHub Actions executes the same commands.

## Known limitations

- This is a local prototype. No email verification, account recovery, periodic rescans, malware feeds, universal lookalike/brand detection, or full phishing classification. Domains and content can change after a scan; the preview includes the last scan time and final scanned URL. Heuristics can miss scams or flag legitimate pages.
- Static HTML inspection does not execute JavaScript or render a browser. Content injected by scripts, externally loaded scripts, dynamically assigned shadow DOM, and concealed or obfuscated redirects can escape detection even when the original HTML contains plausible static text. Insufficient static text on scripted pages is UNKNOWN, and detected script redirects or embedded content are not verified SAFE. A SAFE verdict is not proof of safety.
- RDAP coverage is incomplete; registration age remains unknown when unavailable. Gemini invocation requires a valid key/model, and model content is not trusted as fact. Prompt-injection detection is heuristic; no model verdict is proof of safety.
- PostgreSQL is required for each redirect so stale verdicts cannot bypass edits/disable. Redis is an optimization; loss of unpersisted stream click events or database unavailability can lose analytics. Referrer is hostname only; after Continue it can reflect the preview origin. User agent categorization is approximate. No raw visitor IP or complete referrer URL stored.
- Each click stream is capped at 1,000 entries, and counting is limited to 60 navigations/minute per visitor; overload intentionally drops analytics, never the redirect. Password-only login cannot impose a hard account-wide verification cutoff without allowing account lockout; an account-wide failure count is advisory for correct credentials, and production should add MFA or step-up challenges for distributed attacks. No multi-instance operational tuning or performance/accuracy claims. Sequential scan consumption is bounded per job; production would add separate queues, backpressure, bounded retention, and an egress firewall in addition to SSRF application checks. Protect Redis and PostgreSQL on a private network; do not expose Compose to the internet. Use TLS, secret management, dependency monitoring and abuse controls before public deployment.
