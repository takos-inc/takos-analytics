# Takos Analytics

Cookie-less, privacy-first lightweight web analytics built with `@takos-inc/edge-kit` for Takoform Edge v1 — featuring daily rotating cryptographic salts, a `< 2 KB` zero-dependency embeddable tracker (`/t.js`), snapshot-consistent SQLite rollups, a calm monochrome owner dashboard, backpressure-aware formula-safe CSV/JSON export, `$0` idle cost (no cron trigger required), and a Streamable-HTTP MCP server (`2025-11-25`).

## Privacy & Architecture

- **Cookie-less, daily pseudonymous visitor estimates**: Zero cookies, zero `localStorage` tracking, zero raw IP storage, and zero browser fingerprinting. Daily unique visitor counts (visitor-days) are derived per UTC day via `SHA-256(daily_salt || "\0" || site_id || "\0" || client_ip || "\0" || user_agent_family)`, where `daily_salt` is generated once per UTC day via WebCrypto `crypto.getRandomValues` and pruned after the retention window. Because salts rotate daily, multi-day `unique_visitors` figures represent summed daily unique visitors (visitor-days) and `bounce_rate` measures single-page visitor-days.
- **Client-side & server-side data minimization**: `/t.js` strips all non-UTM query strings and `#fragments` and reduces external `document.referrer` to its bare hostname *in the browser before transmission*, preferring `fetch(..., { keepalive: true, mode: "cors", credentials: "omit", headers: { "Content-Type": "text/plain" } })` so cookies are omitted without CORS preflight (falling back to `navigator.sendBeacon` only when `fetch` is unavailable). The Worker independently re-validates and sanitizes every field (`path <= 256` code points, optional `utm_source`/`utm_medium`/`utm_campaign <= 64` code points).
- **Privacy signals, prerendering & bot filtering**: Respects `Sec-GPC: 1` by default (configurable per site), supports opt-in `DNT: 1`, defers `document.prerendering` pages until activation (`prerenderingchange`), and silently filters known crawlers, scrapers, and headless browsers.
- **Strict origin allowlist, Edge IP contract & DoS protection**: Optional per-site `allowed_origins` enforces exact HTTP `Origin` and payload URL origin matching (wildcards rejected). Client IP metadata is read (never stored) from `CF-Connecting-IP`, `True-Client-IP`, `X-Real-IP`, or `X-Forwarded-For`; when absent, responses include `X-Analytics-Client-IP: unavailable` and use a shared fallback rate-limit bucket. Per-site fixed-minute rate limiting (`HTTP 429` + exposed `Retry-After`) and a strict `4 KiB` beacon cap protect SQLite against flooding.
- **Immediate retention visibility & `$0` idle cost**: Expired records (`day < today - retention_days` or prior prune watermark) are immediately excluded from all statistics, listings, and exports — even on paused sites. Physical deletion runs via atomic SQLite-leased piggyback pruning at most once per UTC day plus on-demand `POST /api/sites/:id/prune` (zero cron triggers required).
- **Bounded, resumable exports**: `GET /api/sites/:id/export?range=...&format=csv|json` uses demand-driven `ReadableStream` `pull()` backpressure, O(log N) SQLite row-value keyset pagination `(created_at, id) < (?, ?)`, OWASP CSV formula-cell neutralization, and an explicit per-invocation D1 query budget (500 rows/batch, up to 30 batches = 15,000 rows/request) with `?cursor=` continuation (`has_more`, `next_cursor`).
- **Pure-edge runtime**: Zero `node:*` or `bun:*` runtime imports, dual Takoform Edge `SQLiteDatabase/1.0.0` and Cloudflare D1 compatibility.

## Quick Embed

Add one `<script>` tag to any website `<head>`:

```html
<script defer src="https://your-instance.example/t.js" data-site="my-site"></script>
```

Optional `data-api="https://your-instance.example/api/collect"` overrides the collection endpoint.

## MCP Tools (`/mcp`)

Protected by Takosumi Interface OAuth (`taksrv_*` + RFC 9728 metadata, decoupled `MCP_INTERFACE_OWNER_SUB`) or write-only `MCP_AUTH_TOKEN`, using `validationErrorMode: "tool-error"`:

| Tool | Description |
| --- | --- |
| `list_sites` | List tracked sites with 30-day pageviews and daily unique visitor-day counts. |
| `create_site` | Create a tracked site and return its ready-to-paste embed snippet. |
| `update_site` | Update site settings, allowed origins, privacy flags, retention window, or rate limit. |
| `delete_site` | Permanently delete a site and its stored analytics data. |
| `get_stats` | Retrieve snapshot-consistent KPI summary, zero-filled UTC timeseries, and device/OS/browser breakdowns. |
| `get_top_pages` | Get deterministically paginated top pages for `24h`, `7d`, `30d`, or `90d`. |
| `get_referrers` | Get deterministically paginated top external referrers for `24h`, `7d`, `30d`, or `90d`. |

## Deploy (OpenTofu / Takoform Edge v1)

Both the Worker and the OpenTofu module **fail closed by default**: Takosumi Workspace installs automatically deliver Takosumi Accounts OIDC via `.well-known/takosumi.json`. For standalone installs, configure OIDC, supply `app_access_token`, or explicitly opt in to `-var="allow_unauthenticated_access=true"` for local/private personal use.

```sh
cd deploy/takoform-edge-v1
tofu init -lockfile=readonly
tofu apply
```

**Secret lifecycle note**: Secrets are delivered to `edge_worker_version.private_inputs_wo` via write-only ephemeral inputs and rotated by bumping `private_inputs_version`. When `app_session_secret` or `mcp_auth_token` are omitted, the root module auto-generates `random_bytes` resources stored in OpenTofu state — always use encrypted/protected state or supply externally managed secrets.

Outputs: `launch_url`, `app_url`, `mcp_url`, `worker_name`, `edge_resource_ids`.

## Local Development & Release Pinning

```sh
env -u NODE_ENV bun install
env -u NODE_ENV bun run build
env -u NODE_ENV bun run check
```

Artifact pinning uses the 3-commit immutable `raw.githubusercontent.com` flow:

1. Commit rebuilt payloads under `deploy/takoform-edge-v1/artifacts/` (`SHA1`).
2. Run `env -u NODE_ENV bun scripts/pin-manifests.ts --write-manifests takos-inc/takos-analytics <SHA1>` and commit the generated manifests (`SHA2`).
3. Run `env -u NODE_ENV bun scripts/pin-manifests.ts --pin-variables takos-inc/takos-analytics <SHA2>` and commit `deploy/takoform-edge-v1/variables.tf`.

## License

MIT — see [LICENSE](LICENSE).
