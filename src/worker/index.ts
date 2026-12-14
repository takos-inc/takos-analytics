/**
 * Takos Analytics — Pure Web-Standard Edge Worker entrypoint.
 * Powered by `@takos-inc/edge-kit` (SQLite, Auth, Streamable-HTTP MCP 2025-11-25, HTTP security).
 */

import {
  getCanonicalOrigin,
  jsonResponse,
  readBoundedBytes,
  readBoundedJson,
  safeDecodePathParam,
  withSecurityHeaders,
} from "@takos-inc/edge-kit/http";
import {
  createMcpHandler,
  MCP_PROTOCOL_VERSION,
  toolError,
  toolJson,
  type McpToolDefinition,
} from "@takos-inc/edge-kit/mcp";
import {
  buildEmbedSnippet,
  extractHostsFromOrigins,
  formatUtcDay,
  normalizeCollectTarget,
  normalizeReferrerHost,
  normalizeTimeRange,
  parseCanonicalOriginHeader,
  parseUserAgent,
  renderEventCsvRow,
  renderEventsCsvHeader,
  VALID_TIME_RANGES,
  type TimeRange,
} from "../shared/analytics";
import { TRACKER_SCRIPT_JS } from "../shared/tracker";
import {
  authorizeMcpRequest,
  checkAppAuth,
  handleAuthRoute,
  handleProtectedResourceMetadata,
  verifySameOriginCsrf,
} from "./auth";
import {
  checkAndConsumeRateLimit,
  claimPiggybackPruneLease,
  computeVisitorHash,
  ConflictError,
  countEventsInRange,
  createSite,
  decodeEventExportCursor,
  deleteSite,
  encodeEventExportCursor,
  EXPORT_BATCH_SIZE,
  fetchEventsExportBatch,
  findSiteByIdOrKey,
  findSiteByKey,
  getOrCreateDailySalt,
  getSiteStats,
  getTopPages,
  getTopReferrers,
  listSites,
  MAX_EXPORT_BATCHES,
  pruneSiteData,
  recordPageview,
  resolveEffectiveWindow,
  updateSite,
  ValidationError,
} from "./db";
import type { AnalyticsEnv, ExecutionContextLike } from "./types";

const textDecoder = new TextDecoder("utf-8", { fatal: true });
const MAX_COLLECT_BYTES = 4 * 1024; // 4 KiB strict cap on public beacon payload

const SPA_SHELL_HTML = `<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Takos Analytics — Privacy-First Web Analytics</title>
    <link rel="icon" type="image/svg+xml" href="/icon.svg" />
    <link rel="stylesheet" href="/styles.css" />
  </head>
  <body>
    <div id="app" class="app-root"></div>
    <script type="module" src="/app.js"></script>
  </body>
</html>
`;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function nowMsFromEnv(env: AnalyticsEnv): number {
  return env.__NOW_MS__ ? env.__NOW_MS__() : Date.now();
}

/**
 * Extracts client IP address from supported Edge Host proxy headers (never stored).
 * Returns `{ ip, available }` so deployments lacking client-IP headers use a dedicated
 * degraded fallback mode with explicit observability (`X-Analytics-Client-IP: unavailable`).
 */
function extractClientIp(request: Request): { ip: string; available: boolean } {
  for (const hdr of ["CF-Connecting-IP", "True-Client-IP", "X-Real-IP"]) {
    const val = request.headers.get(hdr)?.trim();
    if (val) return { ip: val, available: true };
  }
  const xff = request.headers.get("X-Forwarded-For")?.trim();
  if (xff) {
    const first = xff.split(",")[0]?.trim();
    if (first) return { ip: first, available: true };
  }
  return { ip: "no-ip", available: false };
}

/**
 * Centralized CORS header builder for `/api/collect` responses (`P3-03`).
 * Always emits `Vary: Origin` so intermediaries never mix responses across origins.
 */
function collectCorsHeaders(
  allowedOrigin: string | null,
  options: { exposeRetryAfter?: boolean; omitAllowOrigin?: boolean; clientIpUnavailable?: boolean } = {},
): Record<string, string> {
  const headers: Record<string, string> = {
    Vary: "Origin",
  };
  if (!options.omitAllowOrigin) {
    headers["Access-Control-Allow-Origin"] = allowedOrigin ?? "*";
  }
  if (options.exposeRetryAfter) {
    headers["Access-Control-Expose-Headers"] = "Retry-After";
  }
  if (options.clientIpUnavailable) {
    headers["X-Analytics-Client-IP"] = "unavailable";
  }
  return headers;
}

function emptyCollectNoContent(corsHeaders: Record<string, string>): Response {
  return new Response(null, {
    status: 204,
    headers: {
      ...corsHeaders,
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    },
  });
}

function buildMcpTools(env: AnalyticsEnv): McpToolDefinition[] {
  return [
    {
      name: "list_sites",
      description:
        "List tracked analytics sites with 30-day pageviews and daily unique visitor-day counts.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          limit: { type: "integer", minimum: 1, maximum: 50 },
          offset: { type: "integer", minimum: 0, maximum: 100000 },
        },
      },
      handler: async (args) => {
        const res = await listSites(env.DB, {
          limit: typeof args.limit === "number" ? args.limit : undefined,
          offset: typeof args.offset === "number" ? args.offset : undefined,
          nowMs: nowMsFromEnv(env),
        });
        return toolJson(res);
      },
    },
    {
      name: "create_site",
      description:
        "Create a new tracked site with optional allowed origins, GPC/DNT privacy flags, retention window, and per-minute rate limit.",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["name"],
        properties: {
          name: { type: "string", minLength: 1, maxLength: 160 },
          site_key: { type: "string", minLength: 2, maxLength: 64 },
          domain: { type: "string", maxLength: 253 },
          allowed_origins: {
            type: "array",
            maxItems: 50,
            items: { type: "string", minLength: 1, maxLength: 256 },
          },
          respect_dnt: { type: "boolean" },
          respect_gpc: { type: "boolean" },
          retention_days: { type: "integer", minimum: 7, maximum: 3650 },
          rate_limit_per_minute: { type: "integer", minimum: 10, maximum: 5000 },
          is_active: { type: "boolean" },
        },
      },
      handler: async (args, ctx) => {
        try {
          const site = await createSite(
            env.DB,
            {
              name: args.name as string,
              site_key: typeof args.site_key === "string" ? args.site_key : undefined,
              domain: typeof args.domain === "string" ? args.domain : undefined,
              allowed_origins: args.allowed_origins,
              respect_dnt: args.respect_dnt,
              respect_gpc: args.respect_gpc,
              retention_days: args.retention_days,
              rate_limit_per_minute: args.rate_limit_per_minute,
              is_active: args.is_active,
            },
            nowMsFromEnv(env),
          );
          return toolJson({
            site,
            embed_snippet: buildEmbedSnippet(ctx.origin, site.site_key),
          });
        } catch (err) {
          return toolError(err instanceof Error ? err.message : "Failed to create site");
        }
      },
    },
    {
      name: "update_site",
      description:
        "Update an existing site's name, site_key, domain, allowed origins, privacy settings, retention window, rate limit, or active status. At least one updatable field is required.",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["id_or_key"],
        properties: {
          id_or_key: { type: "string", minLength: 1, maxLength: 128 },
          name: { type: "string", minLength: 1, maxLength: 160 },
          site_key: { type: "string", minLength: 2, maxLength: 64 },
          domain: { type: "string", maxLength: 253 },
          allowed_origins: {
            type: "array",
            maxItems: 50,
            items: { type: "string", minLength: 1, maxLength: 256 },
          },
          respect_dnt: { type: "boolean" },
          respect_gpc: { type: "boolean" },
          retention_days: { type: "integer", minimum: 7, maximum: 3650 },
          rate_limit_per_minute: { type: "integer", minimum: 10, maximum: 5000 },
          is_active: { type: "boolean" },
          expected_revision: { type: "integer", minimum: 1 },
        },
      },
      handler: async (args) => {
        try {
          const site = await updateSite(
            env.DB,
            args.id_or_key as string,
            {
              name: args.name,
              site_key: args.site_key,
              domain: args.domain,
              allowed_origins: args.allowed_origins,
              respect_dnt: args.respect_dnt,
              respect_gpc: args.respect_gpc,
              retention_days: args.retention_days,
              rate_limit_per_minute: args.rate_limit_per_minute,
              is_active: args.is_active,
              expected_revision: args.expected_revision,
            },
            nowMsFromEnv(env),
          );
          if (!site) return toolError(`Site not found: ${String(args.id_or_key)}`);
          return toolJson({ site });
        } catch (err) {
          return toolError(err instanceof Error ? err.message : "Failed to update site");
        }
      },
    },
    {
      name: "delete_site",
      description: "Permanently delete a site and all of its stored analytics events and rollups.",
      annotations: { destructiveHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["id_or_key"],
        properties: {
          id_or_key: { type: "string", minLength: 1, maxLength: 128 },
        },
      },
      handler: async (args) => {
        const deleted = await deleteSite(env.DB, args.id_or_key as string);
        if (!deleted) return toolError(`Site not found: ${String(args.id_or_key)}`);
        return toolJson({ deleted: true, id: deleted.id, site_key: deleted.site_key });
      },
    },
    {
      name: "get_stats",
      description:
        "Retrieve snapshot-consistent KPI summary (pageviews, daily unique visitor-days using UTC-rotating salts, single-page visitor-day bounce rate, average pages per visitor-day, top page), UTC timeseries (rolling 24h or UTC calendar 7d/30d/90d), and device/OS/browser breakdowns.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["site_id_or_key"],
        properties: {
          site_id_or_key: { type: "string", minLength: 1, maxLength: 128 },
          range: { type: "string", enum: [...VALID_TIME_RANGES] },
        },
      },
      handler: async (args) => {
        const site = await findSiteByIdOrKey(env.DB, args.site_id_or_key as string);
        if (!site) return toolError(`Site not found: ${String(args.site_id_or_key)}`);
        const range = normalizeTimeRange(typeof args.range === "string" ? args.range : undefined);
        const stats = await getSiteStats(env.DB, site, range, nowMsFromEnv(env));
        return toolJson({
          site: stats.site,
          range: stats.range,
          from: stats.from,
          to: stats.to,
          summary: stats.summary,
          timeseries: stats.timeseries,
          devices: stats.devices,
        });
      },
    },
    {
      name: "get_top_pages",
      description:
        "Get deterministically paginated top pages ranked by pageviews and daily unique visitor-days for a site.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["site_id_or_key"],
        properties: {
          site_id_or_key: { type: "string", minLength: 1, maxLength: 128 },
          range: { type: "string", enum: [...VALID_TIME_RANGES] },
          limit: { type: "integer", minimum: 1, maximum: 50 },
          offset: { type: "integer", minimum: 0, maximum: 10000 },
        },
      },
      handler: async (args) => {
        const site = await findSiteByIdOrKey(env.DB, args.site_id_or_key as string);
        if (!site) return toolError(`Site not found: ${String(args.site_id_or_key)}`);
        const range = normalizeTimeRange(typeof args.range === "string" ? args.range : undefined);
        const res = await getTopPages(env.DB, site, range, {
          limit: typeof args.limit === "number" ? args.limit : undefined,
          offset: typeof args.offset === "number" ? args.offset : undefined,
          nowMs: nowMsFromEnv(env),
        });
        return toolJson({
          site_id: site.id,
          site_key: site.site_key,
          ...res,
        });
      },
    },
    {
      name: "get_referrers",
      description:
        "Get deterministically paginated top external referrer hostnames ranked by pageviews and daily unique visitor-days for a site.",
      annotations: { readOnlyHint: true, idempotentHint: true },
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["site_id_or_key"],
        properties: {
          site_id_or_key: { type: "string", minLength: 1, maxLength: 128 },
          range: { type: "string", enum: [...VALID_TIME_RANGES] },
          limit: { type: "integer", minimum: 1, maximum: 50 },
          offset: { type: "integer", minimum: 0, maximum: 10000 },
        },
      },
      handler: async (args) => {
        const site = await findSiteByIdOrKey(env.DB, args.site_id_or_key as string);
        if (!site) return toolError(`Site not found: ${String(args.site_id_or_key)}`);
        const range = normalizeTimeRange(typeof args.range === "string" ? args.range : undefined);
        const res = await getTopReferrers(env.DB, site, range, {
          limit: typeof args.limit === "number" ? args.limit : undefined,
          offset: typeof args.offset === "number" ? args.offset : undefined,
          nowMs: nowMsFromEnv(env),
        });
        return toolJson({
          site_id: site.id,
          site_key: site.site_key,
          ...res,
        });
      },
    },
  ];
}

async function handlePublicCollect(
  request: Request,
  env: AnalyticsEnv,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const originHeader = parseCanonicalOriginHeader(request.headers.get("Origin"));

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        ...collectCorsHeaders(originHeader),
        "Access-Control-Allow-Methods": "POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Max-Age": "86400",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
      },
    });
  }

  if (request.method !== "POST") {
    return jsonResponse({ error: "Method Not Allowed" }, 405, {
      Allow: "POST, OPTIONS",
      Vary: "Origin",
    });
  }

  const read = await readBoundedBytes(request, MAX_COLLECT_BYTES);
  if (!read.ok) {
    return jsonResponse({ error: read.error }, read.status, collectCorsHeaders(null));
  }

  let parsedRaw: unknown;
  try {
    parsedRaw = JSON.parse(textDecoder.decode(read.bytes));
  } catch {
    return jsonResponse({ error: "Invalid JSON beacon payload" }, 400, collectCorsHeaders(null));
  }

  if (!isRecord(parsedRaw)) {
    return jsonResponse({ error: "Expected JSON object payload" }, 400, collectCorsHeaders(null));
  }

  const rawSiteKey = typeof parsedRaw.site === "string" ? parsedRaw.site.trim() : "";
  if (!rawSiteKey || rawSiteKey.length > 128) {
    return jsonResponse({ error: "Missing or invalid site key" }, 400, collectCorsHeaders(null));
  }

  const site = await findSiteByKey(env.DB, rawSiteKey);
  if (!site) {
    return jsonResponse({ error: "Unknown site" }, 400, collectCorsHeaders(null));
  }

  if (!site.is_active) {
    return jsonResponse(
      { error: "Collection is paused for this site" },
      403,
      collectCorsHeaders(null, { omitAllowOrigin: true }),
    );
  }

  // Strict per-site allowed_origins enforcement
  let matchedOrigin: string | null = null;
  if (site.allowed_origins.length > 0) {
    if (!originHeader || !site.allowed_origins.includes(originHeader)) {
      return jsonResponse(
        { error: "Origin not allowed for this site" },
        403,
        collectCorsHeaders(null, { omitAllowOrigin: true }),
      );
    }
    matchedOrigin = originHeader;
  }

  const baseCors = collectCorsHeaders(matchedOrigin);

  const targetRes = normalizeCollectTarget({
    url: parsedRaw.url,
    path: parsedRaw.path,
    utm_source: parsedRaw.utm_source,
    utm_medium: parsedRaw.utm_medium,
    utm_campaign: parsedRaw.utm_campaign,
  });
  if (!targetRes.ok) {
    return jsonResponse({ error: targetRes.error }, 400, baseCors);
  }
  const target = targetRes.value;

  if (
    site.allowed_origins.length > 0 &&
    target.pageOrigin &&
    !site.allowed_origins.includes(target.pageOrigin)
  ) {
    return jsonResponse(
      { error: "Page URL origin not allowed for this site" },
      403,
      collectCorsHeaders(null, { omitAllowOrigin: true }),
    );
  }

  // Privacy signal enforcement: Sec-GPC: 1 (default on) & DNT: 1 (opt-in)
  const gpcHeader = request.headers.get("Sec-GPC")?.trim();
  if (site.respect_gpc && gpcHeader === "1") {
    return emptyCollectNoContent(baseCors);
  }
  const dntHeader = request.headers.get("DNT")?.trim();
  if (site.respect_dnt && dntHeader === "1") {
    return emptyCollectNoContent(baseCors);
  }

  // Bot/crawler User-Agent filtering
  const ua = parseUserAgent(request.headers.get("User-Agent"));
  if (ua.isBot) {
    return emptyCollectNoContent(baseCors);
  }

  const nowMs = nowMsFromEnv(env);
  const utcDay = formatUtcDay(nowMs);
  const nowIso = new Date(nowMs).toISOString();
  const clientIpInfo = extractClientIp(request);

  const responseCors = collectCorsHeaders(matchedOrigin, {
    clientIpUnavailable: !clientIpInfo.available,
  });

  // Race-free daily rotating cryptographic salt
  const dailySaltHex = await getOrCreateDailySalt(env.DB, utcDay, nowIso);

  // Per-(site, salted IP) per-minute rate limit; elevated shared fallback budget when host omits IP headers (P2-06)
  const effectiveRateLimit = clientIpInfo.available
    ? site.rate_limit_per_minute
    : Math.max(site.rate_limit_per_minute * 5, 600);
  const rateCheck = await checkAndConsumeRateLimit(
    env.DB,
    site.id,
    dailySaltHex,
    clientIpInfo.ip,
    effectiveRateLimit,
    nowMs,
  );
  if (!rateCheck.allowed) {
    return jsonResponse(
      { error: "Rate limit exceeded" },
      429,
      {
        ...collectCorsHeaders(matchedOrigin, {
          exposeRetryAfter: true,
          clientIpUnavailable: !clientIpInfo.available,
        }),
        "Retry-After": String(rateCheck.retryAfterSeconds),
      },
    );
  }

  const visitorHash = await computeVisitorHash(dailySaltHex, site.id, clientIpInfo.ip, ua.family_key);

  let originHost: string | null = null;
  if (originHeader) {
    try {
      originHost = new URL(originHeader).hostname.toLowerCase();
    } catch {
      originHost = null;
    }
  }
  // Complete first-party self-host set (P3-02)
  const selfHosts: (string | null)[] = [
    target.pageHost,
    originHost,
    site.domain || null,
    ...extractHostsFromOrigins(site.allowed_origins),
  ];
  const referrerHost = normalizeReferrerHost(parsedRaw.referrer, selfHosts);

  await recordPageview(env.DB, {
    site_id: site.id,
    visitor_hash: visitorHash,
    path: target.path,
    referrer_host: referrerHost,
    utm_source: target.utm_source,
    utm_medium: target.utm_medium,
    utm_campaign: target.utm_campaign,
    device_type: ua.device_type,
    os_family: ua.os_family,
    browser_family: ua.browser_family,
    nowMs,
  });

  // Coordinated bounded piggyback retention cleanup via atomic SQLite lease (P2-01, $0 idle cost)
  if (site.last_pruned_day !== utcDay) {
    const pruneWork = async () => {
      const claimed = await claimPiggybackPruneLease(env.DB, site.id, utcDay, nowMs, 300);
      if (!claimed) return;
      await pruneSiteData(env.DB, site, { batchLimit: 300, nowMs });
    };
    if (ctx) {
      ctx.waitUntil(pruneWork().catch(() => {}));
    } else {
      await pruneWork().catch(() => {});
    }
  }

  return emptyCollectNoContent(responseCors);
}

export async function handleFetch(
  request: Request,
  env: AnalyticsEnv,
  ctx?: ExecutionContextLike,
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/healthz" && request.method === "GET") {
    return jsonResponse({
      ok: true,
      service: "takos-analytics",
      version: "0.1.0",
      protocolVersion: MCP_PROTOCOL_VERSION,
    });
  }

  // Public embeddable < 2 KB cookie-less tracker script
  if (path === "/t.js" && (request.method === "GET" || request.method === "HEAD")) {
    return new Response(request.method === "HEAD" ? null : TRACKER_SCRIPT_JS, {
      status: 200,
      headers: {
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "public, max-age=3600",
        "Access-Control-Allow-Origin": "*",
        "Cross-Origin-Resource-Policy": "cross-origin",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
      },
    });
  }

  // Public privacy-first ingestion beacon + CORS preflight
  if (path === "/api/collect") {
    return handlePublicCollect(request, env, ctx);
  }

  // RFC 9728 OAuth Protected Resource Metadata
  const prm = handleProtectedResourceMetadata(request, url, env);
  if (prm) return prm;

  // Streamable-HTTP MCP (2025-11-25) with strict JSON Schema validation & SEP-1303 tool-error mode
  if (path === "/mcp") {
    const mcpHandler = createMcpHandler({
      serverInfo: { name: "takos-analytics", version: "0.1.0", title: "Takos Analytics" },
      instructions:
        "Manage privacy-first cookie-less web analytics sites and query snapshot-consistent pageview, daily visitor-day, top page, and referrer statistics.",
      tools: buildMcpTools(env),
      canonicalAppUrl: env.APP_URL,
      validationErrorMode: "tool-error",
      authorize: async (req) => authorizeMcpRequest(req, env),
    });
    return mcpHandler(request);
  }

  // Auth routes
  if (path.startsWith("/api/auth/")) {
    const authRes = await handleAuthRoute(request, url, env);
    if (authRes) return authRes;
    return jsonResponse({ error: "Not Found" }, 404);
  }

  // Owner-protected REST API
  if (path.startsWith("/api/")) {
    const auth = await checkAppAuth(request, env);
    if (!auth.authenticated) {
      return jsonResponse({ error: "Unauthorized", authMode: auth.authMode }, 401);
    }

    const isMutation =
      request.method === "POST" ||
      request.method === "PUT" ||
      request.method === "PATCH" ||
      request.method === "DELETE";
    if (isMutation && auth.viaCookie && !verifySameOriginCsrf(request, env.APP_URL)) {
      return jsonResponse({ error: "Cross-origin mutation rejected" }, 403);
    }

    const nowMs = nowMsFromEnv(env);
    const origin = getCanonicalOrigin(request, env.APP_URL);

    // List / create sites: /api/sites
    if (path === "/api/sites" && request.method === "GET") {
      const limit = url.searchParams.get("limit") ? Number(url.searchParams.get("limit")) : undefined;
      const offset = url.searchParams.get("offset") ? Number(url.searchParams.get("offset")) : undefined;
      return jsonResponse({
        ...(await listSites(env.DB, { limit, offset, nowMs })),
        origin,
      });
    }

    if (path === "/api/sites" && request.method === "POST") {
      const parsed = await readBoundedJson(request, 64 * 1024);
      if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
      if (!isRecord(parsed.data)) return jsonResponse({ error: "Expected JSON object" }, 400);
      try {
        const site = await createSite(
          env.DB,
          {
            name: typeof parsed.data.name === "string" ? parsed.data.name : "",
            site_key: typeof parsed.data.site_key === "string" ? parsed.data.site_key : undefined,
            domain: typeof parsed.data.domain === "string" ? parsed.data.domain : undefined,
            allowed_origins: parsed.data.allowed_origins,
            respect_dnt: parsed.data.respect_dnt,
            respect_gpc: parsed.data.respect_gpc,
            retention_days: parsed.data.retention_days,
            rate_limit_per_minute: parsed.data.rate_limit_per_minute,
            is_active: parsed.data.is_active,
          },
          nowMs,
        );
        return jsonResponse(
          { site, embed_snippet: buildEmbedSnippet(origin, site.site_key) },
          201,
        );
      } catch (err) {
        if (err instanceof ConflictError) return jsonResponse({ error: err.message }, 409);
        if (err instanceof ValidationError) return jsonResponse({ error: err.message }, 400);
        return jsonResponse({ error: "Failed to create site" }, 500);
      }
    }

    // Site stats: GET /api/sites/:id/stats?range=24h|7d|30d|90d
    const statsMatch = /^\/api\/sites\/([^/]+)\/stats$/u.exec(path);
    if (statsMatch && request.method === "GET") {
      const decoded = safeDecodePathParam(statsMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: decoded.error }, 400);
      const site = await findSiteByIdOrKey(env.DB, decoded.value);
      if (!site) return jsonResponse({ error: "Site not found" }, 404);
      const range = normalizeTimeRange(url.searchParams.get("range"));
      return jsonResponse(await getSiteStats(env.DB, site, range, nowMs));
    }

    // Top pages: GET /api/sites/:id/pages?range=...&limit=&offset=
    const pagesMatch = /^\/api\/sites\/([^/]+)\/pages$/u.exec(path);
    if (pagesMatch && request.method === "GET") {
      const decoded = safeDecodePathParam(pagesMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: decoded.error }, 400);
      const site = await findSiteByIdOrKey(env.DB, decoded.value);
      if (!site) return jsonResponse({ error: "Site not found" }, 404);
      const range = normalizeTimeRange(url.searchParams.get("range"));
      const limit = url.searchParams.get("limit") ? Number(url.searchParams.get("limit")) : undefined;
      const offset = url.searchParams.get("offset") ? Number(url.searchParams.get("offset")) : undefined;
      return jsonResponse({
        site_id: site.id,
        site_key: site.site_key,
        ...(await getTopPages(env.DB, site, range, { limit, offset, nowMs })),
      });
    }

    // Top referrers: GET /api/sites/:id/referrers?range=...&limit=&offset=
    const refsMatch = /^\/api\/sites\/([^/]+)\/referrers$/u.exec(path);
    if (refsMatch && request.method === "GET") {
      const decoded = safeDecodePathParam(refsMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: decoded.error }, 400);
      const site = await findSiteByIdOrKey(env.DB, decoded.value);
      if (!site) return jsonResponse({ error: "Site not found" }, 404);
      const range = normalizeTimeRange(url.searchParams.get("range"));
      const limit = url.searchParams.get("limit") ? Number(url.searchParams.get("limit")) : undefined;
      const offset = url.searchParams.get("offset") ? Number(url.searchParams.get("offset")) : undefined;
      return jsonResponse({
        site_id: site.id,
        site_key: site.site_key,
        ...(await getTopReferrers(env.DB, site, range, { limit, offset, nowMs })),
      });
    }

    // Backpressure-aware, query-budgeted, cursor-resumable streaming export (P1-03, P2-10, P2-11)
    // GET /api/sites/:id/export?range=24h|7d|30d|90d&format=csv|json[&cursor=<opaque>][&max_batches=1..30]
    const exportMatch = /^\/api\/sites\/([^/]+)\/export$/u.exec(path);
    if (exportMatch && request.method === "GET") {
      const decoded = safeDecodePathParam(exportMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: decoded.error }, 400);
      const site = await findSiteByIdOrKey(env.DB, decoded.value);
      if (!site) return jsonResponse({ error: "Site not found" }, 404);
      const range: TimeRange = normalizeTimeRange(url.searchParams.get("range"));
      const format = url.searchParams.get("format") === "json" ? "json" : "csv";
      const safeName = site.site_key.replace(/[^a-zA-Z0-9_-]/gu, "-") || "site";
      const win = resolveEffectiveWindow(site, range, nowMs);

      const rawCursor = url.searchParams.get("cursor");
      let startCursor: { createdAt: string; id: string } | undefined;
      if (rawCursor !== null && rawCursor.trim() !== "") {
        const parsedCursor = decodeEventExportCursor(rawCursor);
        if (!parsedCursor || parsedCursor.createdAt > win.toIso) {
          return jsonResponse({ error: "Invalid export continuation cursor" }, 400);
        }
        startCursor = parsedCursor;
      }

      const rawMaxBatches = url.searchParams.get("max_batches");
      let maxBatches = MAX_EXPORT_BATCHES;
      if (rawMaxBatches !== null && rawMaxBatches.trim() !== "") {
        const n = Number(rawMaxBatches);
        if (!Number.isInteger(n) || n < 1 || n > MAX_EXPORT_BATCHES) {
          return jsonResponse(
            { error: `max_batches must be an integer between 1 and ${MAX_EXPORT_BATCHES}` },
            400,
          );
        }
        maxBatches = n;
      }

      const maxRowsPerRequest = maxBatches * EXPORT_BATCH_SIZE;
      const totalEvents = await countEventsInRange(env.DB, site.id, win.effectiveFromIso, win.toIso);
      const encoder = new TextEncoder();

      if (format === "json") {
        const stats = await getSiteStats(env.DB, site, range, nowMs);
        const exportedAt = new Date(nowMs).toISOString();

        let preambleSent = false;
        let finished = false;
        let cancelled = false;
        let firstItem = true;
        let batchesFetched = 0;
        let exportedCount = 0;
        let afterCreatedAt = startCursor?.createdAt;
        let afterId = startCursor?.id;

        const stream = new ReadableStream<Uint8Array>({
          async pull(controller) {
            if (cancelled || finished) {
              if (!finished) {
                finished = true;
                controller.close();
              }
              return;
            }
            try {
              if (!preambleSent) {
                preambleSent = true;
                const preamble = `{"site":${JSON.stringify(stats.site)},"range":${JSON.stringify(
                  range,
                )},"from":${JSON.stringify(win.effectiveFromIso)},"to":${JSON.stringify(
                  win.toIso,
                )},"exported_at":${JSON.stringify(exportedAt)},"summary":${JSON.stringify(
                  stats.summary,
                )},"top_pages":${JSON.stringify(stats.top_pages)},"top_referrers":${JSON.stringify(
                  stats.top_referrers,
                )},"devices":${JSON.stringify(stats.devices)},"total_events":${totalEvents},"events":[`;
                controller.enqueue(encoder.encode(preamble));
                return;
              }

              const isFinalAllowedBatch = batchesFetched + 1 >= maxBatches;
              const requestLimit = isFinalAllowedBatch ? EXPORT_BATCH_SIZE + 1 : EXPORT_BATCH_SIZE;
              const fetched = await fetchEventsExportBatch(env.DB, site.id, {
                fromIso: win.effectiveFromIso,
                toIso: win.toIso,
                afterCreatedAt,
                afterId,
                limit: requestLimit,
              });
              if (cancelled) return;
              batchesFetched++;

              const hasMoreAfterBudget = isFinalAllowedBatch && fetched.length > EXPORT_BATCH_SIZE;
              const pageRows = hasMoreAfterBudget ? fetched.slice(0, EXPORT_BATCH_SIZE) : fetched;

              if (pageRows.length > 0) {
                let chunk = "";
                for (const ev of pageRows) {
                  const cleanRow = {
                    created_at: ev.created_at,
                    path: ev.path,
                    referrer_host: ev.referrer_host,
                    utm_source: ev.utm_source,
                    utm_medium: ev.utm_medium,
                    utm_campaign: ev.utm_campaign,
                    device_type: ev.device_type,
                    os_family: ev.os_family,
                    browser_family: ev.browser_family,
                  };
                  chunk += `${firstItem ? "" : ","}${JSON.stringify(cleanRow)}`;
                  firstItem = false;
                  exportedCount++;
                  afterCreatedAt = ev.created_at;
                  afterId = ev.id;
                }
                controller.enqueue(encoder.encode(chunk));
              }

              if (hasMoreAfterBudget || pageRows.length < EXPORT_BATCH_SIZE) {
                const nextCursor =
                  hasMoreAfterBudget && afterCreatedAt && afterId
                    ? encodeEventExportCursor(afterCreatedAt, afterId)
                    : null;
                const epilogue = `],"exported_count":${exportedCount},"has_more":${
                  hasMoreAfterBudget ? "true" : "false"
                },"next_cursor":${JSON.stringify(nextCursor)}}`;
                controller.enqueue(encoder.encode(epilogue));
                finished = true;
                controller.close();
              }
            } catch (err) {
              finished = true;
              controller.error(err);
            }
          },
          cancel() {
            cancelled = true;
          },
        });

        return withSecurityHeaders(
          new Response(stream, {
            status: 200,
            headers: {
              "Content-Type": "application/json; charset=utf-8",
              "Content-Disposition": `attachment; filename="${safeName}-${range}-analytics.json"`,
              "Cache-Control": "no-store",
              "X-Export-Total": String(totalEvents),
              "X-Export-Max-Rows": String(maxRowsPerRequest),
            },
          }),
        );
      }

      // Demand-driven formula-safe streaming CSV export (P1-03, P2-10, P2-11)
      let headerSent = false;
      let finished = false;
      let cancelled = false;
      let batchesFetched = 0;
      let afterCreatedAt = startCursor?.createdAt;
      let afterId = startCursor?.id;

      const csvStream = new ReadableStream<Uint8Array>({
        async pull(controller) {
          if (cancelled || finished) {
            if (!finished) {
              finished = true;
              controller.close();
            }
            return;
          }
          try {
            if (!headerSent) {
              headerSent = true;
              controller.enqueue(encoder.encode(renderEventsCsvHeader()));
              return;
            }
            if (batchesFetched >= maxBatches) {
              finished = true;
              controller.close();
              return;
            }
            const batch = await fetchEventsExportBatch(env.DB, site.id, {
              fromIso: win.effectiveFromIso,
              toIso: win.toIso,
              afterCreatedAt,
              afterId,
              limit: EXPORT_BATCH_SIZE,
            });
            if (cancelled) return;
            batchesFetched++;

            if (batch.length > 0) {
              let chunk = "";
              for (const ev of batch) {
                chunk += renderEventCsvRow(ev);
                afterCreatedAt = ev.created_at;
                afterId = ev.id;
              }
              controller.enqueue(encoder.encode(chunk));
            }
            if (batch.length < EXPORT_BATCH_SIZE || batchesFetched >= maxBatches) {
              finished = true;
              controller.close();
            }
          } catch (err) {
            finished = true;
            controller.error(err);
          }
        },
        cancel() {
          cancelled = true;
        },
      });

      const csvHeaders: Record<string, string> = {
        "Content-Type": "text/csv; charset=utf-8",
        "Content-Disposition": `attachment; filename="${safeName}-${range}-analytics.csv"`,
        "Cache-Control": "no-store",
        "X-Export-Total": String(totalEvents),
        "X-Export-Max-Rows": String(maxRowsPerRequest),
      };
      if (!startCursor && totalEvents > maxRowsPerRequest) {
        csvHeaders["X-Export-Truncated"] = "true";
      }

      return withSecurityHeaders(
        new Response(csvStream, {
          status: 200,
          headers: csvHeaders,
        }),
      );
    }

    // Manual retention cleanup: POST /api/sites/:id/prune
    const pruneMatch = /^\/api\/sites\/([^/]+)\/prune$/u.exec(path);
    if (pruneMatch && request.method === "POST") {
      const decoded = safeDecodePathParam(pruneMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: decoded.error }, 400);
      const site = await findSiteByIdOrKey(env.DB, decoded.value);
      if (!site) return jsonResponse({ error: "Site not found" }, 404);

      let retentionDaysOverride: number | undefined;
      const contentLen = request.headers.get("Content-Length");
      if (contentLen !== "0") {
        const read = await readBoundedBytes(request, 16 * 1024);
        if (!read.ok) return jsonResponse({ error: read.error }, read.status);
        if (read.bytes.byteLength > 0) {
          let parsed: unknown;
          try {
            parsed = JSON.parse(textDecoder.decode(read.bytes));
          } catch {
            return jsonResponse({ error: "Invalid JSON payload" }, 400);
          }
          if (!isRecord(parsed)) {
            return jsonResponse({ error: "Expected JSON object" }, 400);
          }
          if (parsed.retention_days !== undefined) {
            if (typeof parsed.retention_days !== "number") {
              return jsonResponse({ error: "retention_days must be an integer" }, 400);
            }
            retentionDaysOverride = parsed.retention_days;
          }
        }
      }

      try {
        const result = await pruneSiteData(env.DB, site, {
          retentionDaysOverride,
          batchLimit: 2000,
          nowMs,
        });
        return jsonResponse({ ok: true, site_id: site.id, ...result });
      } catch (err) {
        if (err instanceof ValidationError) return jsonResponse({ error: err.message }, 400);
        return jsonResponse({ error: "Failed to prune site data" }, 500);
      }
    }

    // Individual site CRUD: /api/sites/:id
    const siteMatch = /^\/api\/sites\/([^/]+)$/u.exec(path);
    if (siteMatch) {
      const decoded = safeDecodePathParam(siteMatch[1]!);
      if (!decoded.ok) return jsonResponse({ error: decoded.error }, 400);

      if (request.method === "GET") {
        const site = await findSiteByIdOrKey(env.DB, decoded.value);
        if (!site) return jsonResponse({ error: "Site not found" }, 404);
        return jsonResponse({ site, embed_snippet: buildEmbedSnippet(origin, site.site_key) });
      }

      if (request.method === "PATCH" || request.method === "PUT") {
        const parsed = await readBoundedJson(request, 64 * 1024);
        if (!parsed.ok) return jsonResponse({ error: parsed.error }, parsed.status);
        if (!isRecord(parsed.data)) return jsonResponse({ error: "Expected JSON object" }, 400);
        try {
          // Pass raw fields directly so malformed types (e.g. string expected_revision) return 400 (P2-13)
          const site = await updateSite(
            env.DB,
            decoded.value,
            {
              name: parsed.data.name,
              site_key: parsed.data.site_key,
              domain: parsed.data.domain,
              allowed_origins: parsed.data.allowed_origins,
              respect_dnt: parsed.data.respect_dnt,
              respect_gpc: parsed.data.respect_gpc,
              retention_days: parsed.data.retention_days,
              rate_limit_per_minute: parsed.data.rate_limit_per_minute,
              is_active: parsed.data.is_active,
              expected_revision: parsed.data.expected_revision,
            },
            nowMs,
          );
          if (!site) return jsonResponse({ error: "Site not found" }, 404);
          return jsonResponse({ site, embed_snippet: buildEmbedSnippet(origin, site.site_key) });
        } catch (err) {
          if (err instanceof ConflictError) return jsonResponse({ error: err.message }, 409);
          if (err instanceof ValidationError) return jsonResponse({ error: err.message }, 400);
          return jsonResponse({ error: "Failed to update site" }, 500);
        }
      }

      if (request.method === "DELETE") {
        const deleted = await deleteSite(env.DB, decoded.value);
        if (!deleted) return jsonResponse({ error: "Site not found" }, 404);
        return jsonResponse({ deleted: true, id: deleted.id, site_key: deleted.site_key });
      }
    }

    return jsonResponse({ error: "Not Found" }, 404);
  }

  // Serve SPA shell for owner dashboard
  if ((path === "/" || path === "/index.html") && (request.method === "GET" || request.method === "HEAD")) {
    return withSecurityHeaders(
      new Response(request.method === "HEAD" ? null : SPA_SHELL_HTML, {
        status: 200,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-cache",
        },
      }),
    );
  }

  if (env.ASSETS) {
    const assetRes = await env.ASSETS.fetch(request);
    return withSecurityHeaders(assetRes);
  }

  return withSecurityHeaders(new Response("Not Found", { status: 404 }));
}

export default {
  fetch: handleFetch,
};
