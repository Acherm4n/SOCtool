# Security

JDLThreatIntel is a static front end (GitHub Pages) plus one Cloudflare Worker
(`worker/`) that holds every API key. The browser never sees a key.

## Reporting a vulnerability

Please open a private GitHub security advisory on this repository
(Security → Report a vulnerability) rather than a public issue.

## Controls

### Backend (Cloudflare Worker — `worker/src/index.js`)

| Area | Control |
|---|---|
| Secrets | All keys are Worker secrets (`wrangler secret put`), never in code or the repo |
| Origin | Requests are accepted only from `ALLOWED_ORIGINS` (Origin, else Referer); others get 403. CORS reflects only allowed origins |
| Methods | Each route allows one method; anything else gets 405 with `Allow` |
| Input validation | Strict allow-lists: hashes (MD5/SHA-1/SHA-256), IPv4/IPv6, domains, http(s) URLs ≤ 2048 chars, UUIDs, sandbox task IDs. One path segment only, so no path or query injection into upstream URLs |
| Rate limiting | Workers Rate Limiting: 60 requests/min per IP (lookups), 5/min (submissions) |
| Bot protection | Cloudflare Turnstile on submit routes (URL scan, sandbox upload) when `TURNSTILE_SECRET` is set; hostname is verified |
| Uploads | Multipart only, non-empty, size cap `MAX_UPLOAD_MB` (413 above it), file name sanitised |
| Errors | Generic messages only; upstream bodies and stack traces go to Worker logs, never to the client. Unknown paths are not reflected |
| Timeouts | Every upstream call is aborted after 20 s (504) |
| Response headers | `nosniff`, `no-store`, `no-referrer`, `X-Frame-Options: DENY`, `CSP: default-src 'none'; frame-ancestors 'none'`, HSTS, Permissions-Policy |
| Output | Sandbox reports are normalised and every string or array is length-bounded before it is returned |

### Front end

| Area | Control |
|---|---|
| CSP | Meta CSP: `default-src 'none'`, scripts only from self and Turnstile, explicit `connect-src` allow-list, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`, `worker-src 'none'` |
| XSS | Every value from an API or the user is HTML-escaped (`esc()`); links pass `safeUrl()` (http/https only); verdicts and kinds are allow-listed |
| Routing | Hash routes render only if the argument is ≤ 2048 chars and is valid for that page |
| Stored data | Case data and history in `localStorage` are re-validated (`sanitizeCase`) on every load and on case-file import (5 MB cap) |
| Reports | The report preview is a sandboxed iframe (no scripts) and the exported HTML carries its own `default-src 'none'` CSP |
| Clickjacking | `js/guard.js` refuses to render inside a frame (a meta CSP cannot set `frame-ancestors`) |
| Referrer | `no-referrer`, so investigated URLs are not leaked to third parties |

## Deploying the Worker

```bash
cd worker
npx wrangler secret put VT_KEY          # repeat for each key below
npx wrangler deploy
```

Secrets: `VT_KEY`, `ABUSEIPDB_KEY`, `GREYNOISE_KEY`, `ABUSECH_KEY`, `URLSCAN_KEY`,
`ANYRUN_KEY`, `TRIAGE_KEY`, and optionally `TURNSTILE_SECRET`.

Rate limits are declared in `wrangler.toml` (`[[ratelimits]]`); adjust the limits there.

### Turnstile (recommended)

1. Cloudflare dashboard → Turnstile → add a widget for `jdlimpag.github.io` (mode: Managed or Invisible).
2. Put the **site key** in `js/core.js` (`TURNSTILE_SITEKEY`).
3. Put the **secret key** on the Worker: `npx wrangler secret put TURNSTILE_SECRET`.

Until both are set, submissions work without the challenge and are protected only by the origin check and rate limit.

## Key hygiene

- Rotate any key that was ever pasted into a chat, an issue, a commit or a screenshot.
- Use the lowest tier and least privilege each provider offers; set spend or quota alerts.
- Check the Worker logs (Observability) for spikes in 403, 429 or 5xx responses.

## Accepted risks

- `style-src 'unsafe-inline'`: the UI uses inline style attributes. Scripts are still locked down, so this does not allow script execution.
- Origin checks stop browsers on other sites, not scripted clients that forge headers. Rate limits and Turnstile are the backstop for those.
- Google Fonts, Shodan InternetDB, AlienVault OTX and RDAP are called directly from the browser, so they see the visitor's IP and the indicator being looked up.
- Files sent to ANY.RUN or Triage, and URLs sent to urlscan.io, may be visible to other users of those services, depending on the plan. Do not submit confidential files.
- Case data stays in the browser's `localStorage` and is not encrypted. Clear it on shared machines by starting a new case.
