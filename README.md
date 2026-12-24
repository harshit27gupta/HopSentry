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

Single Express app with one background worker loop, PostgreSQL, and Redis. The worker dispatches due jobs from a SQL outbox into Redis Streams, consumes with a consumer group, and recovers pending entries with XAUTOCLAIM. The SQL queue is always polled independently; scans continue even when Redis is unavailable. Streams are only wake-up notifications for scans. The job itself is leased and fenced; a late or superseded scan cannot overwrite a newer link version. Redis is not the source of truth for verdicts: every public navigation checks the current enabled status and revision in PostgreSQL before using any cached snapshot. Editing, disabling, deleting, and scanning increment or invalidate revisions; cache entries expire after 30 seconds. Click IDs prevent double counting. Clicks use a capped stream and bulk database writes; under Redis failure the bounded best-effort fallback writes to PostgreSQL.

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
- Auth stores only a hash of the random opaque session token server-side; HTTP-only SameSite=Strict cookie, secure when HTTPS configured, exact Origin on signup/login, session CSRF token for mutations. Passwords salted with scrypt. Rate limits use HMAC of client IP, normalized login email and user ID where appropriate; raw IPs are not persisted. Login uses atomic in-flight reservations with successful attempts released: at most 10 failures/15 minutes per IP and per email/IP pair. An account-wide count of 50 failures/15 minutes returns 429 for further invalid credentials but does not reject a correct password from an unthrottled source, avoiding account lockout. Signup is capped at 10/15 minutes per IP, creation at 40/minute per IP and user, edits at 20/minute per user, and each user can own up to 100 links. Set TRUST_PROXY_CIDRS only to the actual trusted proxy IPs/CIDRs and firewall direct traffic; otherwise forwarded headers are ignored. Rate-limited mutations fail closed if Redis unavailable.
- Page fetching accepts only HTTP(S), ports 80/443, no credentials; rejects local/reserved IPs (IPv4, IPv6, IPv4-mapped IPv6), all DNS answers must be public, and socket uses the checked IP with original Host/TLS hostname. Every redirect re-resolves and revalidates, maximum three redirects, five seconds total, one MiB body, no scripts or external resource loads. Compressed responses are refused. Network-policy violations are BLOCKED; fetch errors preserve deterministic domain warnings when present, otherwise retry and exhaust to UNKNOWN.
- HTML parsing runs in an isolated memory-limited worker thread with a two-second deadline and 60,000-node budget; parse/resource failures are suspicious and keep original and final domain findings. Opaque content (including insufficient static text, meta refresh, embedded frames/objects, and detectable JavaScript redirects) cannot be SAFE. The parser inspects declarative shadow DOM, SVG foreignObject, semantic and adjacent form labels, and contenteditable fields without executing scripts. Signals include IP hostname, RDAP age, decoded lookalike labels (including 0/o and 1/l substitutions, plus a short explicit list of joined authentication/risk words), normalized brand impersonation (also ignoring invisible format characters) and sensitive credential fields. Exact verified brand domains are excluded from the lookalike heuristic; this is not a general site-safety allowlist or email authentication rule. Ordinary unrelated brand mentions with sensitive fields remain UNKNOWN unless stronger evidence warrants a warning; third-party OAuth button labels (including sign-up/register phrases) and logos inside authentication buttons alone are not impersonation, but OAuth phrases in primary headings or titles and brand logos outside those buttons still count as page identity. Password fields alone do not trigger warnings; mature-domain card/CVV forms remain UNKNOWN rather than SUSPICIOUS. Rules establish a risk floor; invalid or unavailable AI cannot erase a deterministic warning; strict risk validation and bounded prose remain. Reasons are labeled rule or AI.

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
