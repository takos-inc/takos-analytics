import { afterEach, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  createMockD1Database,
  createMockEdgeSqlite,
  createMockInterfaceOAuthFetch,
} from "@takos-inc/edge-kit/testing";
import {
  buildEmbedSnippet,
  neutralizeCsvCell,
  normalizeAllowedOrigins,
  normalizeCollectTarget,
  normalizeReferrerHost,
  normalizeSiteKey,
  parseUserAgent,
} from "../src/shared/analytics";
import { TRACKER_SCRIPT_JS } from "../src/shared/tracker";
import {
  claimPiggybackPruneLease,
  createSite,
  findSiteByIdOrKey,
  getOrCreateDailySalt,
  pruneSiteData,
  recordPageview,
} from "../src/worker/db";
import { handleFetch } from "../src/worker/index";
import type { AnalyticsEnv } from "../src/worker/types";

const schemaSql = readFileSync(resolve(import.meta.dir, "../migrations/0001_init.sql"), "utf8");
const iconSvg = readFileSync(resolve(import.meta.dir, "../public/icon.svg"), "utf8");

const cleanups: (() => void)[] = [];
afterEach(() => {
  while (cleanups.length > 0) cleanups.pop()?.();
});

async function makeEdgeEnv(overrides: Partial<AnalyticsEnv> = {}): Promise<{
  env: AnalyticsEnv;
  raw: {
    exec: (sql: string) => unknown;
    query: (sql: string) => { all: (...p: unknown[]) => unknown[]; get: (...p: unknown[]) => unknown };
  };
}> {
  const mock = await createMockEdgeSqlite({ schemaSql });
  cleanups.push(mock.close);
  return {
    env: {
      DB: mock.db,
      ALLOW_UNAUTHENTICATED_ACCESS: "1",
      MCP_AUTH_TOKEN: "analytics-mcp-secret",
      APP_URL: "https://analytics.example.test",
      ...overrides,
    },
    raw: mock.raw,
  };
}

async function makeD1Env(overrides: Partial<AnalyticsEnv> = {}): Promise<{
  env: AnalyticsEnv;
  raw: {
    exec: (sql: string) => unknown;
    query: (sql: string) => { all: (...p: unknown[]) => unknown[]; get: (...p: unknown[]) => unknown };
  };
}> {
  const mock = await createMockD1Database({ schemaSql });
  cleanups.push(mock.close);
  return {
    env: {
      DB: mock.db,
      ALLOW_UNAUTHENTICATED_ACCESS: "1",
      MCP_AUTH_TOKEN: "analytics-mcp-secret",
      APP_URL: "https://analytics.example.test",
      ...overrides,
    },
    raw: mock.raw,
  };
}

async function callMcp(
  env: AnalyticsEnv,
  body: unknown,
  headers: Record<string, string> = {},
): Promise<Response> {
  return handleFetch(
    new Request("https://analytics.example.test/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer analytics-mcp-secret",
        "MCP-Protocol-Version": "2025-11-25",
        ...headers,
      },
      body: JSON.stringify(body),
    }),
    env,
  );
}

function base64UrlEncodeBytes(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

describe("Takos Analytics — Privacy, normalization, UA parsing, tracker & CSV safety", () => {
  test("site_key normalization is strictly idempotent and rejects 1-char / empty inputs", () => {
    const edge = `${"a".repeat(63)}-trailing-extra`;
    const s1 = normalizeSiteKey(edge);
    expect(s1.endsWith("-")).toBe(false);
    expect(normalizeSiteKey(s1)).toBe(s1);
    expect(normalizeSiteKey("My Blog.Example!")).toBe("my-blog-example");
    expect(normalizeSiteKey("x")).toBe("");
    expect(normalizeSiteKey("   ")).toBe("");
  });

  test("allowed_origins rejects wildcards, control chars (repeatedly without regex drift), paths, credentials, and non-http(s)", () => {
    const good = normalizeAllowedOrigins([
      "https://Example.COM",
      "https://example.com",
      "http://localhost:3000",
    ]);
    expect(good.ok).toBe(true);
    if (good.ok) {
      expect(good.origins).toEqual(["https://example.com", "http://localhost:3000"]);
    }
    expect(normalizeAllowedOrigins(["https://*.example.com"]).ok).toBe(false);
    expect(normalizeAllowedOrigins(["https://example.com/path"]).ok).toBe(false);
    expect(normalizeAllowedOrigins(["https://user:pass@example.com"]).ok).toBe(false);
    expect(normalizeAllowedOrigins(["javascript:alert(1)"]).ok).toBe(false);
    expect(normalizeAllowedOrigins(["not-a-url"]).ok).toBe(false);
    // Repeated control-char rejection must never flip due to stateful RegExp lastIndex (P3-01)
    for (let i = 0; i < 5; i++) {
      expect(normalizeAllowedOrigins(["https://example.com\u0007"]).ok).toBe(false);
    }
  });

  test("strips all non-UTM query parameters and fragments while retaining capped UTM tags", () => {
    const res = normalizeCollectTarget({
      url: "https://blog.example.com/docs//guide/?token=secret123&email=person@example.com&utm_source=hn&utm_medium=social&utm_campaign=launch#section-2",
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value.path).toBe("/docs/guide");
      expect(res.value.utm_source).toBe("hn");
      expect(res.value.utm_medium).toBe("social");
      expect(res.value.utm_campaign).toBe("launch");
      expect(res.value.path).not.toContain("secret123");
      expect(res.value.path).not.toContain("section-2");
    }

    const root = normalizeCollectTarget({ url: "https://blog.example.com/?fbclid=xyz" });
    expect(root.ok).toBe(true);
    if (root.ok) {
      expect(root.value.path).toBe("/");
      expect(root.value.utm_source).toBe("");
    }
  });

  test("referrer normalization keeps only external hostnames and ignores self-referrals", () => {
    expect(
      normalizeReferrerHost("https://news.ycombinator.com/item?id=12345", ["blog.example.com"]),
    ).toBe("news.ycombinator.com");
    expect(
      normalizeReferrerHost("https://blog.example.com/about", ["blog.example.com"]),
    ).toBe("");
    expect(normalizeReferrerHost("javascript:alert(1)", [])).toBe("");
    expect(normalizeReferrerHost("data:text/html,hi", [])).toBe("");
  });

  test("User-Agent parser filters bots/crawlers and extracts coarse device/OS/browser families", () => {
    expect(parseUserAgent("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)").isBot).toBe(true);
    expect(parseUserAgent("curl/8.7.1").isBot).toBe(true);
    expect(parseUserAgent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 HeadlessChrome/125.0").isBot).toBe(true);
    expect(parseUserAgent("GPTBot/1.0").isBot).toBe(true);

    const macChrome = parseUserAgent(
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    );
    expect(macChrome.isBot).toBe(false);
    expect(macChrome.device_type).toBe("desktop");
    expect(macChrome.os_family).toBe("macOS");
    expect(macChrome.browser_family).toBe("Chrome");

    const iosSafari = parseUserAgent(
      "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
    );
    expect(iosSafari.isBot).toBe(false);
    expect(iosSafari.device_type).toBe("mobile");
    expect(iosSafari.os_family).toBe("iOS");
    expect(iosSafari.browser_family).toBe("Safari");

    const winEdge = parseUserAgent(
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0",
    );
    expect(winEdge.device_type).toBe("desktop");
    expect(winEdge.os_family).toBe("Windows");
    expect(winEdge.browser_family).toBe("Edge");
  });

  test("CSV cell neutralization prevents OWASP formula injection on =, +, -, @, tab, CR, and padded payloads", () => {
    expect(neutralizeCsvCell("=CMD|' /C calc'!A0")).toBe(`"'=CMD|' /C calc'!A0"`);
    expect(neutralizeCsvCell("+1+1")).toBe(`"'+1+1"`);
    expect(neutralizeCsvCell("-2+3")).toBe(`"'-2+3"`);
    expect(neutralizeCsvCell("@SUM(A1:A5)")).toBe(`"'@SUM(A1:A5)"`);
    expect(neutralizeCsvCell('  =HYPERLINK("https://evil.test")')).toBe(
      `"'  =HYPERLINK(""https://evil.test"")"`,
    );
    expect(neutralizeCsvCell("\t=1+1")).toBe(`"'\t=1+1"`);
    expect(neutralizeCsvCell("/pricing")).toBe("/pricing");
  });

  test("tracker script (/t.js) minimizes payload in browser (no query/fragment/ref path), omits cookies, defers document.prerendering, and tracks SPA", () => {
    const bytes = Buffer.byteLength(TRACKER_SCRIPT_JS, "utf8");
    expect(bytes).toBeGreaterThan(200);
    expect(bytes).toBeLessThan(2048);
    expect(TRACKER_SCRIPT_JS).not.toContain("localStorage");
    expect(TRACKER_SCRIPT_JS).not.toContain("sessionStorage");
    expect(TRACKER_SCRIPT_JS).not.toContain("document.cookie");

    const sentPayloads: { url: string; rawBody: string; init?: RequestInit }[] = [];
    const winListeners = new Map<string, (() => void)[]>();
    const docListeners = new Map<string, (() => void)[]>();
    const loc = {
      protocol: "https:",
      href: "https://docs.example.test/start?utm_source=gh&secret_token=never-send-this#private-anchor",
      pathname: "/start",
    };
    const mockWindow: Record<string, unknown> = {
      location: loc,
      history: {
        pushState(_state: unknown, _title: string, nextUrl?: string) {
          if (nextUrl) {
            const u = new URL(nextUrl, loc.href);
            loc.href = u.href;
            loc.pathname = u.pathname;
          }
        },
      },
      navigator: {},
      fetch(ep: string, init?: RequestInit) {
        sentPayloads.push({ url: ep, rawBody: String(init?.body ?? ""), init });
        return Promise.resolve(new Response(null, { status: 204 }));
      },
      addEventListener(ev: string, fn: () => void) {
        const arr = winListeners.get(ev) ?? [];
        arr.push(fn);
        winListeners.set(ev, arr);
      },
    };
    const mockScript = {
      src: "https://analytics.example.test/t.js",
      getAttribute(name: string) {
        if (name === "data-site") return "docs-site";
        return null;
      },
    };
    const mockDocument = {
      currentScript: mockScript,
      referrer: "https://github.com/private-org/secret-repo?code=xyz",
      prerendering: true,
      visibilityState: "hidden",
      querySelector: () => mockScript,
      addEventListener(ev: string, fn: () => void) {
        const arr = docListeners.get(ev) ?? [];
        arr.push(fn);
        docListeners.set(ev, arr);
      },
      removeEventListener(ev: string, fn: () => void) {
        const arr = docListeners.get(ev) ?? [];
        docListeners.set(
          ev,
          arr.filter((f) => f !== fn),
        );
      },
    };

    const runner = new Function("window", "document", TRACKER_SCRIPT_JS);
    runner(mockWindow, mockDocument);

    // 1. Modern prerendering MUST NOT transmit before activation (P2-05)
    expect(sentPayloads.length).toBe(0);
    expect((docListeners.get("prerenderingchange") ?? []).length).toBe(1);

    // 2. Activate prerendered page -> fires exactly 1 minimized, cookie-omitting fetch beacon (P1-04 / P2-04)
    mockDocument.prerendering = false;
    mockDocument.visibilityState = "visible";
    for (const fn of [...(docListeners.get("prerenderingchange") ?? [])]) fn();

    expect(sentPayloads.length).toBe(1);
    const first = sentPayloads[0]!;
    expect(first.url).toBe("https://analytics.example.test/api/collect");
    expect(first.init?.credentials).toBe("omit");
    expect(first.init?.keepalive).toBe(true);
    // Transmitted wire bytes MUST NOT contain non-UTM query params, fragment, or referrer path!
    expect(first.rawBody).not.toContain("never-send-this");
    expect(first.rawBody).not.toContain("private-anchor");
    expect(first.rawBody).not.toContain("secret-repo");
    const body1 = JSON.parse(first.rawBody) as Record<string, string>;
    expect(body1.site).toBe("docs-site");
    expect(body1.url).toBe("https://docs.example.test/start");
    expect(body1.utm_source).toBe("gh");
    expect(body1.referrer).toBe("https://github.com");

    // 3. SPA pushState fires second pageview with no referrer
    (mockWindow.history as { pushState: (s: unknown, t: string, u: string) => void }).pushState(
      {},
      "",
      "/guide?secret=dropped",
    );
    expect(sentPayloads.length).toBe(2);
    expect(sentPayloads[1]!.rawBody).not.toContain("dropped");
    const body2 = JSON.parse(sentPayloads[1]!.rawBody) as Record<string, string>;
    expect(body2.url).toBe("https://docs.example.test/guide");
    expect(body2.referrer).toBeUndefined();

    // 4. popstate back to /start fires third pageview
    loc.href = "https://docs.example.test/start";
    loc.pathname = "/start";
    for (const fn of winListeners.get("popstate") ?? []) fn();
    expect(sentPayloads.length).toBe(3);

    expect(iconSvg).toContain("<svg");
    expect(iconSvg).not.toMatch(/<script|<style|<foreignObject|<use|href=|on[a-z]+=/iu);
    expect(buildEmbedSnippet("https://analytics.example.test/", "docs-site")).toBe(
      `<script defer src="https://analytics.example.test/t.js" data-site="docs-site"></script>`,
    );
  });
});

describe("Takos Analytics — Public beacon, CORS/origins, rate-limit, IP metadata, salt rotation, retention & exports", () => {
  test("GET /t.js serves < 2 KB script with safe headers and CORS *", async () => {
    const { env } = await makeEdgeEnv();
    const res = await handleFetch(new Request("https://analytics.example.test/t.js"), env);
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toBe("application/javascript; charset=utf-8");
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(res.headers.get("Cross-Origin-Resource-Policy")).toBe("cross-origin");
    expect(res.headers.get("Set-Cookie")).toBeNull();
    const text = await res.text();
    expect(Buffer.byteLength(text, "utf8")).toBeLessThan(2048);
  });

  test("enforces allowed_origins, consistent Vary: Origin, 4 KiB cap, GPC/DNT, bots, self-referrer alternate hosts, missing IP header, and 429 Retry-After", async () => {
    let clockMs = Date.parse("2026-06-15T12:00:00.000Z");
    const { env, raw } = await makeEdgeEnv({ __NOW_MS__: () => clockMs });

    const createRes = await handleFetch(
      new Request("https://analytics.example.test/api/sites", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "My Blog",
          site_key: "my-blog",
          domain: "blog.example.com",
          allowed_origins: ["https://blog.example.com", "https://www.blog.example.com"],
          respect_gpc: true,
          respect_dnt: true,
          rate_limit_per_minute: 10,
        }),
      }),
      env,
    );
    expect(createRes.status).toBe(201);
    const { site } = (await createRes.json()) as { site: { id: string; site_key: string } };

    // CORS preflight OPTIONS /api/collect
    const optRes = await handleFetch(
      new Request("https://analytics.example.test/api/collect", {
        method: "OPTIONS",
        headers: { Origin: "https://blog.example.com" },
      }),
      env,
    );
    expect(optRes.status).toBe(204);
    expect(optRes.headers.get("Access-Control-Allow-Origin")).toBe("https://blog.example.com");
    expect(optRes.headers.get("Vary")).toBe("Origin");

    // 1. Rejects > 4 KiB payload
    const bigRes = await handleFetch(
      new Request("https://analytics.example.test/api/collect", {
        method: "POST",
        headers: { "Content-Type": "text/plain", Origin: "https://blog.example.com" },
        body: JSON.stringify({ site: "my-blog", url: `https://blog.example.com/${"a".repeat(4200)}` }),
      }),
      env,
    );
    expect(bigRes.status).toBe(413);
    expect(bigRes.headers.get("Vary")).toBe("Origin");

    // 2. Rejects missing Origin or disallowed Origin (including prefix-spoofed host!)
    for (const badOrigin of [null, "https://evil.com", "https://blog.example.com.evil.com"]) {
      const headers: Record<string, string> = { "Content-Type": "text/plain" };
      if (badOrigin) headers.Origin = badOrigin;
      const r = await handleFetch(
        new Request("https://analytics.example.test/api/collect", {
          method: "POST",
          headers,
          body: JSON.stringify({ site: "my-blog", url: "https://blog.example.com/home" }),
        }),
        env,
      );
      expect(r.status).toBe(403);
      expect(r.headers.get("Access-Control-Allow-Origin")).toBeNull();
      expect(r.headers.get("Vary")).toBe("Origin");
    }

    // 3. Rejects mismatched payload URL origin even with valid Origin header
    const mismatchRes = await handleFetch(
      new Request("https://analytics.example.test/api/collect", {
        method: "POST",
        headers: { "Content-Type": "text/plain", Origin: "https://blog.example.com" },
        body: JSON.stringify({ site: "my-blog", url: "https://other.example.com/spoof" }),
      }),
      env,
    );
    expect(mismatchRes.status).toBe(403);

    const browserUa =
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36";

    // 4. Drops Sec-GPC: 1, DNT: 1, and bot UAs silently (204, 0 events stored)
    const filteredHeaderCases: Record<string, string>[] = [
      { "Sec-GPC": "1", "User-Agent": browserUa },
      { DNT: "1", "User-Agent": browserUa },
      { "User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" },
    ];
    for (const extraHeaders of filteredHeaderCases) {
      const r = await handleFetch(
        new Request("https://analytics.example.test/api/collect", {
          method: "POST",
          headers: {
            "Content-Type": "text/plain",
            Origin: "https://blog.example.com",
            "CF-Connecting-IP": "198.51.100.10",
            ...extraHeaders,
          },
          body: JSON.stringify({ site: "my-blog", url: "https://blog.example.com/ignored" }),
        }),
        env,
      );
      expect(r.status).toBe(204);
      expect(r.headers.get("Vary")).toBe("Origin");
    }
    const cntAfterFiltered = raw.query("SELECT COUNT(*) AS c FROM events").get() as { c: number };
    expect(Number(cntAfterFiltered.c)).toBe(0);

    // 5. Self-referrer from alternate allowed_origin host (`www.blog.example.com`) is treated as direct (P3-02)
    //    AND missing IP header emits `X-Analytics-Client-IP: unavailable` (P2-06)
    const noIpRes = await handleFetch(
      new Request("https://analytics.example.test/api/collect", {
        method: "POST",
        headers: {
          "Content-Type": "text/plain",
          Origin: "https://blog.example.com",
          "User-Agent": browserUa,
        },
        body: JSON.stringify({
          site: "my-blog",
          url: "https://blog.example.com/self-ref-check",
          referrer: "https://www.blog.example.com/landing",
        }),
      }),
      env,
    );
    expect(noIpRes.status).toBe(204);
    expect(noIpRes.headers.get("X-Analytics-Client-IP")).toBe("unavailable");
    const selfRefEv = raw
      .query("SELECT referrer_host FROM events WHERE path = '/self-ref-check'")
      .get() as { referrer_host: string };
    expect(selfRefEv.referrer_host).toBe("");

    // 6. Accepted hits up to rate_limit_per_minute (10), then 11th returns 429 + exposed Retry-After (P3-03)
    for (let i = 0; i < 10; i++) {
      const ok = await handleFetch(
        new Request("https://analytics.example.test/api/collect", {
          method: "POST",
          headers: {
            "Content-Type": "text/plain",
            Origin: "https://blog.example.com",
            "User-Agent": browserUa,
            "CF-Connecting-IP": "198.51.100.42",
          },
          body: JSON.stringify({
            site: "my-blog",
            url: `https://blog.example.com/post-${i}?secret=no-store&utm_source=hn`,
            referrer: "https://news.ycombinator.com/item?id=999",
          }),
        }),
        env,
      );
      expect(ok.status).toBe(204);
      expect(ok.headers.get("Set-Cookie")).toBeNull();
      expect(ok.headers.get("Vary")).toBe("Origin");
      expect(ok.headers.get("X-Analytics-Client-IP")).toBeNull();
    }

    const limited = await handleFetch(
      new Request("https://analytics.example.test/api/collect", {
        method: "POST",
        headers: {
          "Content-Type": "text/plain",
          Origin: "https://blog.example.com",
          "User-Agent": browserUa,
          "CF-Connecting-IP": "198.51.100.42",
        },
        body: JSON.stringify({ site: "my-blog", url: "https://blog.example.com/post-11" }),
      }),
      env,
    );
    expect(limited.status).toBe(429);
    expect(limited.headers.get("Access-Control-Expose-Headers")).toContain("Retry-After");
    expect(Number(limited.headers.get("Retry-After"))).toBeGreaterThanOrEqual(1);

    // Zero raw IPs, zero secret query strings, zero raw UA versions stored
    const allEvents = raw.query("SELECT * FROM events").all() as Record<string, unknown>[];
    const dumped = JSON.stringify(allEvents);
    expect(dumped).not.toContain("198.51.100.42");
    expect(dumped).not.toContain("no-store");
    expect(dumped).not.toContain("10_15_7");

    // Advance clock past minute window -> resets rate limit
    clockMs += 65_000;
    const afterReset = await handleFetch(
      new Request("https://analytics.example.test/api/collect", {
        method: "POST",
        headers: {
          "Content-Type": "text/plain",
          Origin: "https://blog.example.com",
          "User-Agent": browserUa,
          "CF-Connecting-IP": "198.51.100.42",
        },
        body: JSON.stringify({ site: "my-blog", url: "https://blog.example.com/post-0" }),
      }),
      env,
    );
    expect(afterReset.status).toBe(204);
  });

  test("partial retention pruning (301 events, 300 batch) keeps stats & exports 100% consistent, enforces paused/reduced retention, coordinates atomic lease, and accounts for >500 expired salts", async () => {
    let clockMs = Date.parse("2026-01-10T10:00:00.000Z");
    const { env, raw } = await makeEdgeEnv({ __NOW_MS__: () => clockMs });

    const site = await createSite(
      env.DB,
      { name: "Retention Site", site_key: "ret-site", retention_days: 30, rate_limit_per_minute: 5000 },
      clockMs,
    );

    // Insert 301 events for one visitor on 2026-01-10 (P1-02 reproducer!)
    const saltDay1 = await getOrCreateDailySalt(env.DB, "2026-01-10", new Date(clockMs).toISOString());
    expect(saltDay1.length).toBe(64);
    for (let i = 0; i < 301; i++) {
      await recordPageview(env.DB, {
        site_id: site.id,
        visitor_hash: "v_single_visitor_hash",
        path: "/heavy",
        referrer_host: "",
        utm_source: "",
        utm_medium: "",
        utm_campaign: "",
        device_type: "desktop",
        os_family: "Linux",
        browser_family: "Firefox",
        nowMs: clockMs + i * 100,
      });
    }

    // Advance 40 days -> 2026-01-10 is now expired under 30d retention
    clockMs = Date.parse("2026-02-20T10:00:00.000Z");

    // Partial prune with batchLimit = 300 deletes 300 of 301 events, leaving 1 physical row
    const partial = await pruneSiteData(env.DB, site, { batchLimit: 300, nowMs: clockMs });
    expect(partial.deleted_events).toBe(300);
    expect(partial.has_more_site_rows).toBe(true);
    expect(partial.has_more).toBe(true);

    // IMMEDIATELY after partial prune, BOTH stats AND JSON/CSV exports MUST agree (0 visible!) (P1-02)
    const statsRes = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${site.id}/stats?range=90d`),
      env,
    );
    const statsJson = (await statsRes.json()) as { summary: { pageviews: number } };
    expect(statsJson.summary.pageviews).toBe(0);

    const exportRes = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${site.id}/export?range=90d&format=json`),
      env,
    );
    const exportJson = (await exportRes.json()) as {
      total_events: number;
      summary: { pageviews: number };
      events: unknown[];
    };
    expect(exportJson.summary.pageviews).toBe(0);
    expect(exportJson.total_events).toBe(0);
    expect(exportJson.events.length).toBe(0);

    // P2-01: Atomic piggyback prune lease allows only ONE concurrent claimer
    const leaseClaims = await Promise.all([
      claimPiggybackPruneLease(env.DB, site.id, "2026-02-20", clockMs + 120_000, 300),
      claimPiggybackPruneLease(env.DB, site.id, "2026-02-20", clockMs + 120_000, 300),
      claimPiggybackPruneLease(env.DB, site.id, "2026-02-20", clockMs + 120_000, 300),
      claimPiggybackPruneLease(env.DB, site.id, "2026-02-20", clockMs + 120_000, 300),
    ]);
    expect(leaseClaims.filter(Boolean).length).toBe(1);

    // P2-03: Seed 501 expired daily_salts -> first prune deletes 500 and MUST report has_more_salts=true & has_more=true!
    for (let d = 0; d < 501; d++) {
      const pastDay = new Date(Date.parse("2024-01-01T00:00:00Z") + d * 86_400_000)
        .toISOString()
        .slice(0, 10);
      raw.exec(
        `INSERT OR IGNORE INTO daily_salts (day, salt_hex, created_at) VALUES ('${pastDay}', '${"a".repeat(64)}', '2024-01-01T00:00:00Z')`,
      );
    }
    const freshSite = (await findSiteByIdOrKey(env.DB, site.id))!;
    const saltPass1 = await pruneSiteData(env.DB, freshSite, { batchLimit: 300, nowMs: clockMs });
    expect(saltPass1.deleted_salts).toBe(500);
    expect(saltPass1.has_more_salts).toBe(true);
    expect(saltPass1.has_more).toBe(true);
    const afterPass1 = (await findSiteByIdOrKey(env.DB, site.id))!;
    expect(afterPass1.last_pruned_day).toBe(""); // NOT marked complete yet!

    const saltPass2 = await pruneSiteData(env.DB, afterPass1, { batchLimit: 300, nowMs: clockMs });
    expect(saltPass2.deleted_salts).toBeGreaterThanOrEqual(1);
    expect(saltPass2.has_more_salts).toBe(false);
    expect(saltPass2.has_more).toBe(false);
    const afterPass2 = (await findSiteByIdOrKey(env.DB, site.id))!;
    expect(afterPass2.last_pruned_day).toBe("2026-02-20");

    // P2-02: Record hit 15 days ago, then pause site AND shrink retention_days to 7 ->
    // hit vanishes immediately from stats & export, and last_pruned_day resets!
    const fifteenDaysAgo = clockMs - 15 * 86_400_000;
    await recordPageview(env.DB, {
      site_id: site.id,
      visitor_hash: "v_paused_test",
      path: "/old-but-recent",
      referrer_host: "",
      utm_source: "",
      utm_medium: "",
      utm_campaign: "",
      device_type: "desktop",
      os_family: "macOS",
      browser_family: "Safari",
      nowMs: fifteenDaysAgo,
    });
    const shrinkRes = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${site.id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ is_active: false, retention_days: 7 }),
      }),
      env,
    );
    expect(shrinkRes.status).toBe(200);
    const shrunk = (await findSiteByIdOrKey(env.DB, site.id))!;
    expect(shrunk.last_pruned_day).toBe("");
    const pausedStatsRes = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${site.id}/stats?range=30d`),
      env,
    );
    const pausedStats = (await pausedStatsRes.json()) as { summary: { pageviews: number } };
    expect(pausedStats.summary.pageviews).toBe(0);
  });

  test("backpressure-aware pull() export respects cancellation, supports cursor resumption, neutralizes CSV formulas, and bounds D1 queries (P1-03 / P2-10 / P2-11)", async () => {
    const clockMs = Date.parse("2026-06-20T15:00:00.000Z");
    const { env } = await makeEdgeEnv({ __NOW_MS__: () => clockMs });
    const site = await createSite(env.DB, { name: "Export Site", site_key: "export-site" }, clockMs);

    // Seed 610 events (exceeds single 500-row batch) including formula payloads
    for (let i = 0; i < 610; i++) {
      await recordPageview(env.DB, {
        site_id: site.id,
        visitor_hash: `v_${i % 10}`,
        path: i === 0 ? "/pricing" : `/p/${i}`,
        referrer_host: "example.org",
        utm_source: i === 0 ? "=CMD|calc" : "blog",
        utm_medium: i === 0 ? "+2+2" : "organic",
        utm_campaign: i === 0 ? "@SUM(A1)" : "launch",
        device_type: "desktop",
        os_family: "macOS",
        browser_family: "Chrome",
        nowMs: clockMs - i * 1000,
      });
    }

    // 1. JSON export with max_batches=1 returns first 500 rows + has_more=true + next_cursor
    const page1Res = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${site.id}/export?range=7d&format=json&max_batches=1`),
      env,
    );
    expect(page1Res.status).toBe(200);
    const page1 = (await page1Res.json()) as {
      total_events: number;
      exported_count: number;
      has_more: boolean;
      next_cursor: string | null;
      events: { path: string; visitor_hash?: string }[];
    };
    expect(page1.total_events).toBe(610);
    expect(page1.exported_count).toBe(500);
    expect(page1.has_more).toBe(true);
    expect(typeof page1.next_cursor).toBe("string");
    expect(page1.events.length).toBe(500);
    expect(page1.events[0]!.visitor_hash).toBeUndefined();

    // 2. Resume page 2 with cursor -> remaining 110 rows, has_more=false, zero overlap!
    const page2Res = await handleFetch(
      new Request(
        `https://analytics.example.test/api/sites/${site.id}/export?range=7d&format=json&max_batches=1&cursor=${encodeURIComponent(page1.next_cursor!)}`,
      ),
      env,
    );
    expect(page2Res.status).toBe(200);
    const page2 = (await page2Res.json()) as {
      exported_count: number;
      has_more: boolean;
      next_cursor: string | null;
      events: unknown[];
    };
    expect(page2.exported_count).toBe(110);
    expect(page2.has_more).toBe(false);
    expect(page2.next_cursor).toBeNull();

    // 3. Backpressure / cancellation test: opening stream and canceling immediately MUST NOT pull batches (P2-10)
    const cancelRes = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${site.id}/export?range=7d&format=csv`),
      env,
    );
    expect(cancelRes.status).toBe(200);
    const reader = cancelRes.body!.getReader();
    const firstChunk = await reader.read(); // reads ONLY CSV header!
    expect(new TextDecoder().decode(firstChunk.value)).toContain("created_at,path,referrer");
    await reader.cancel();

    // 4. Full CSV export neutralizes formula-injection payloads
    const csvRes = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${site.id}/export?range=7d&format=csv`),
      env,
    );
    expect(csvRes.status).toBe(200);
    const csv = await csvRes.text();
    expect(csv).toContain(`"'=CMD|calc"`);
    expect(csv).toContain(`"'+2+2"`);
    expect(csv).toContain(`"'@SUM(A1)"`);
    expect(csv).not.toContain("visitor_hash");
  });

  test("rolling 24h range covers exact 24.00 hours and aligns timeseries, summary, and top pages", async () => {
    const nowMs = Date.parse("2026-07-01T14:30:00.000Z");
    const { env } = await makeEdgeEnv({ __NOW_MS__: () => nowMs });
    const site = await createSite(env.DB, { name: "Rolling 24h", site_key: "rolling-24h" }, nowMs);

    // Event 23h45m ago -> INSIDE rolling 24h!
    await recordPageview(env.DB, {
      site_id: site.id,
      visitor_hash: "v_in",
      path: "/inside",
      referrer_host: "",
      utm_source: "",
      utm_medium: "",
      utm_campaign: "",
      device_type: "desktop",
      os_family: "macOS",
      browser_family: "Chrome",
      nowMs: nowMs - (23 * 60 + 45) * 60_000,
    });
    // Event 24h05m ago -> OUTSIDE rolling 24h!
    await recordPageview(env.DB, {
      site_id: site.id,
      visitor_hash: "v_out",
      path: "/outside",
      referrer_host: "",
      utm_source: "",
      utm_medium: "",
      utm_campaign: "",
      device_type: "desktop",
      os_family: "macOS",
      browser_family: "Chrome",
      nowMs: nowMs - (24 * 60 + 5) * 60_000,
    });

    const statsRes = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${site.id}/stats?range=24h`),
      env,
    );
    const stats = (await statsRes.json()) as {
      from: string;
      to: string;
      summary: { pageviews: number; unique_visitors: number; top_page: string };
      timeseries: { pageviews: number }[];
    };
    expect(Date.parse(stats.to) - Date.parse(stats.from)).toBe(24 * 3_600_000);
    expect(stats.summary.pageviews).toBe(1);
    expect(stats.summary.top_page).toBe("/inside");
    expect(stats.timeseries.reduce((acc, b) => acc + b.pageviews, 0)).toBe(1);
  });
});

describe("Takos Analytics — MCP (2025-11-25), OIDC PKCE/JWKS, Interface OAuth, Validation, CSRF & Dual Edge/D1 Parity", () => {
  test("all 7 MCP tools work end-to-end with validationErrorMode='tool-error', REST rejects malformed revision & empty updates (P2-13)", async () => {
    const clockMs = Date.parse("2026-07-01T14:30:00.000Z");
    const { env } = await makeEdgeEnv({ __NOW_MS__: () => clockMs });

    const initRes = await callMcp(env, {
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "test", version: "1.0" } },
    });
    expect(initRes.status).toBe(200);
    expect(initRes.headers.get("MCP-Protocol-Version")).toBe("2025-11-25");

    const listToolsRes = await callMcp(env, { jsonrpc: "2.0", id: 2, method: "tools/list" });
    const toolsJson = (await listToolsRes.json()) as { result: { tools: { name: string }[] } };
    expect(toolsJson.result.tools.map((t) => t.name)).toEqual([
      "list_sites",
      "create_site",
      "update_site",
      "delete_site",
      "get_stats",
      "get_top_pages",
      "get_referrers",
    ]);

    // validationErrorMode: "tool-error"
    const invalidArgRes = await callMcp(env, {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "create_site", arguments: { name: "Ok", retention_days: 2 } },
    });
    expect(invalidArgRes.status).toBe(200);
    const invalidJson = (await invalidArgRes.json()) as { result?: { isError?: boolean } };
    expect(invalidJson.result?.isError).toBe(true);

    // 1. create_site
    const createRes = await callMcp(env, {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "create_site",
        arguments: {
          name: "Product Docs",
          site_key: "product-docs",
          domain: "docs.example.com",
          retention_days: 60,
        },
      },
    });
    const created = (await createRes.json()) as {
      result: { structuredContent: { site: { id: string; site_key: string; revision: number }; embed_snippet: string } };
    };
    const siteId = created.result.structuredContent.site.id;

    // P2-13: REST rejects malformed expected_revision (string) and empty {} updates with 400 (without advancing revision!)
    const badRev = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${siteId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "Renamed", expected_revision: "1" }),
      }),
      env,
    );
    expect(badRev.status).toBe(400);

    const emptyPatch = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${siteId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      }),
      env,
    );
    expect(emptyPatch.status).toBe(400);

    // Genuine stale revision returns 409
    const staleRev = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${siteId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "Renamed", expected_revision: 99 }),
      }),
      env,
    );
    expect(staleRev.status).toBe(409);

    // 2. update_site with valid revision
    const updRes = await callMcp(env, {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "update_site",
        arguments: { id_or_key: "product-docs", name: "Product Documentation", expected_revision: 1 },
      },
    });
    const updated = (await updRes.json()) as {
      result: { structuredContent: { site: { name: string; revision: number } } };
    };
    expect(updated.result.structuredContent.site.revision).toBe(2);

    // 3. list_sites
    const sitesRes = await callMcp(env, {
      jsonrpc: "2.0",
      id: 6,
      method: "tools/call",
      params: { name: "list_sites", arguments: { limit: 10, offset: 0 } },
    });
    const sitesJson = (await sitesRes.json()) as { result: { structuredContent: { total: number } } };
    expect(sitesJson.result.structuredContent.total).toBe(1);

    // Collect hits
    const uaDesktop = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36";
    const uaMobile = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1";
    for (const h of [
      { ip: "198.51.100.1", ua: uaDesktop, path: "/intro", ref: "https://github.com/org/repo" },
      { ip: "198.51.100.1", ua: uaDesktop, path: "/api", ref: "" },
      { ip: "198.51.100.2", ua: uaMobile, path: "/intro", ref: "https://lobste.rs/s/123" },
      { ip: "198.51.100.3", ua: uaMobile, path: "/pricing", ref: "https://github.com/org/repo" },
    ]) {
      const r = await handleFetch(
        new Request("https://analytics.example.test/api/collect", {
          method: "POST",
          headers: { "Content-Type": "application/json", "User-Agent": h.ua, "CF-Connecting-IP": h.ip },
          body: JSON.stringify({ site: "product-docs", path: h.path, referrer: h.ref }),
        }),
        env,
      );
      expect(r.status).toBe(204);
    }

    // 4. get_stats (24h & 7d)
    for (const range of ["24h", "7d"] as const) {
      const statsCall = await callMcp(env, {
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: { name: "get_stats", arguments: { site_id_or_key: "product-docs", range } },
      });
      const statsJson = (await statsCall.json()) as {
        result: {
          structuredContent: {
            summary: { pageviews: number; unique_visitors: number; top_page: string; bounce_rate: number };
            timeseries: { pageviews: number }[];
          };
        };
      };
      expect(statsJson.result.structuredContent.summary.pageviews).toBe(4);
      expect(statsJson.result.structuredContent.summary.unique_visitors).toBe(3);
      expect(statsJson.result.structuredContent.summary.top_page).toBe("/intro");
      expect(statsJson.result.structuredContent.summary.bounce_rate).toBe(66.7);
      expect(statsJson.result.structuredContent.timeseries.reduce((a, b) => a + b.pageviews, 0)).toBe(4);
    }

    // 5. get_top_pages & 6. get_referrers & 7. delete_site
    const pagesCall = await callMcp(env, {
      jsonrpc: "2.0",
      id: 8,
      method: "tools/call",
      params: { name: "get_top_pages", arguments: { site_id_or_key: "product-docs", range: "7d", limit: 2, offset: 0 } },
    });
    const pagesJson = (await pagesCall.json()) as {
      result: { structuredContent: { pages: { path: string }[]; total: number } };
    };
    expect(pagesJson.result.structuredContent.total).toBe(3);
    expect(pagesJson.result.structuredContent.pages[0]!.path).toBe("/intro");

    const refsCall = await callMcp(env, {
      jsonrpc: "2.0",
      id: 9,
      method: "tools/call",
      params: { name: "get_referrers", arguments: { site_id_or_key: "product-docs", range: "7d" } },
    });
    const refsJson = (await refsCall.json()) as {
      result: { structuredContent: { referrers: { referrer: string; pageviews: number }[] } };
    };
    expect(refsJson.result.structuredContent.referrers[0]!.referrer).toBe("github.com");

    const delCall = await callMcp(env, {
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "delete_site", arguments: { id_or_key: "product-docs" } },
    });
    const delJson = (await delCall.json()) as { result: { structuredContent: { deleted: boolean } } };
    expect(delJson.result.structuredContent.deleted).toBe(true);
  });

  test("full browser OIDC PKCE + ES256 JWKS sign-in lifecycle & decoupled Interface OAuth", async () => {
    // Generate real ES256 keypair for signed ID token verification
    const kp = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const pubJwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
    const issuerUrl = "https://accounts.example.test";
    let capturedNonce = "";

    const ifaceMock = createMockInterfaceOAuthFetch({
      issuerUrl,
      tokens: {
        taksrv_valid_owner: {
          sub: "ws_principal_99",
          aud: "https://analytics.example.test/mcp",
          scope: "mcp.invoke",
          takosumi: {
            workspace_id: "ws_1",
            capsule_id: "cap_1",
            interface_id: "iface_mcp",
            interface_binding_id: "bind_1",
            interface_resolved_revision: 1,
          },
        },
        taksrv_other_user: {
          sub: "ws_principal_other",
          aud: "https://analytics.example.test/mcp",
          scope: "mcp.invoke",
          takosumi: {
            workspace_id: "ws_1",
            capsule_id: "cap_1",
            interface_id: "iface_mcp",
            interface_binding_id: "bind_2",
            interface_resolved_revision: 1,
          },
        },
      },
      fallbackFetch: (async (input: RequestInfo | URL) => {
        const u = String(input);
        if (u === `${issuerUrl}/.well-known/openid-configuration`) {
          return new Response(
            JSON.stringify({
              issuer: issuerUrl,
              authorization_endpoint: `${issuerUrl}/oauth/authorize`,
              token_endpoint: `${issuerUrl}/oauth/token`,
              jwks_uri: `${issuerUrl}/oauth/jwks`,
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (u === `${issuerUrl}/oauth/jwks`) {
          return new Response(
            JSON.stringify({ keys: [{ ...pubJwk, kid: "k1", use: "sig", alg: "ES256" }] }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        if (u === `${issuerUrl}/oauth/token`) {
          const enc = new TextEncoder();
          const hdr = base64UrlEncodeBytes(enc.encode(JSON.stringify({ alg: "ES256", kid: "k1" })));
          const pay = base64UrlEncodeBytes(
            enc.encode(
              JSON.stringify({
                iss: issuerUrl,
                sub: "pairwise_browser_sub_xyz",
                aud: "client_1",
                nonce: capturedNonce,
                exp: Math.floor(Date.now() / 1000) + 300,
              }),
            ),
          );
          const sig = new Uint8Array(
            await crypto.subtle.sign(
              { name: "ECDSA", hash: "SHA-256" },
              kp.privateKey,
              enc.encode(`${hdr}.${pay}`),
            ),
          );
          return new Response(
            JSON.stringify({ id_token: `${hdr}.${pay}.${base64UrlEncodeBytes(sig)}` }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          );
        }
        return new Response("not found", { status: 404 });
      }) as typeof fetch,
    });

    const { env } = await makeEdgeEnv({
      ALLOW_UNAUTHENTICATED_ACCESS: undefined,
      MCP_AUTH_TOKEN: undefined,
      OIDC_ISSUER_URL: issuerUrl,
      OIDC_CLIENT_ID: "client_1",
      OIDC_OWNER_SUB: "pairwise_browser_sub_xyz",
      APP_SESSION_SECRET: "super-secret-session-signing-key-32",
      APP_WORKSPACE_ID: "ws_1",
      APP_CAPSULE_ID: "cap_1",
      __OIDC_FETCH__: ifaceMock.fetch,
    });

    // 1. Browser OIDC login -> sets tx cookie and redirects to authorize
    const loginRes = await handleFetch(new Request("https://analytics.example.test/api/auth/login"), env);
    expect(loginRes.status).toBe(302);
    const authRedirect = new URL(loginRes.headers.get("Location")!);
    const stateParam = authRedirect.searchParams.get("state")!;
    capturedNonce = authRedirect.searchParams.get("nonce")!;
    const txCookie = loginRes.headers.get("Set-Cookie")!.split(";")[0]!;

    // 2. OIDC callback -> verifies ES256 ID token + nonce + ownerSub -> issues HttpOnly session cookie
    const cbRes = await handleFetch(
      new Request(
        `https://analytics.example.test/api/auth/callback?code=auth_code_1&state=${encodeURIComponent(stateParam)}`,
        { headers: { Cookie: txCookie } },
      ),
      env,
    );
    expect(cbRes.status).toBe(302);
    const sessionCookie = cbRes.headers.get("Set-Cookie")!.split(";")[0]!;

    const statusRes = await handleFetch(
      new Request("https://analytics.example.test/api/auth/status", {
        headers: { Cookie: sessionCookie },
      }),
      env,
    );
    const statusJson = (await statusRes.json()) as { authenticated: boolean; authMode: string };
    expect(statusJson.authenticated).toBe(true);
    expect(statusJson.authMode).toBe("oidc");

    // 3. RFC 9728 metadata + Decoupled Interface OAuth
    const prmRes = await handleFetch(
      new Request("https://analytics.example.test/.well-known/oauth-protected-resource"),
      env,
    );
    expect(prmRes.status).toBe(200);

    const ok = await callMcp(
      env,
      { jsonrpc: "2.0", id: 2, method: "ping" },
      { Authorization: "Bearer taksrv_valid_owner" },
    );
    expect(ok.status).toBe(200);

    const restrictedEnv: AnalyticsEnv = { ...env, MCP_INTERFACE_OWNER_SUB: "ws_principal_99" };
    const denied = await callMcp(
      restrictedEnv,
      { jsonrpc: "2.0", id: 3, method: "ping" },
      { Authorization: "Bearer taksrv_other_user" },
    );
    expect(denied.status).toBe(401);
  });

  test("unconfigured Worker truly fails closed (locked mode) and token mode enforces same-origin CSRF on cookie mutations", async () => {
    // True locked mode (P1-05): no OIDC, no APP_ACCESS_TOKEN, no ALLOW_UNAUTHENTICATED_ACCESS
    const { env: lockedEnv } = await makeEdgeEnv({
      ALLOW_UNAUTHENTICATED_ACCESS: undefined,
      APP_ACCESS_TOKEN: undefined,
    });
    const statusRes = await handleFetch(
      new Request("https://analytics.example.test/api/auth/status"),
      lockedEnv,
    );
    const statusJson = (await statusRes.json()) as { authenticated: boolean; authMode: string };
    expect(statusJson.authenticated).toBe(false);
    expect(statusJson.authMode).toBe("locked");

    const lockedApi = await handleFetch(
      new Request("https://analytics.example.test/api/sites"),
      lockedEnv,
    );
    expect(lockedApi.status).toBe(401);

    // Token mode + CSRF enforcement
    const { env: tokenEnv } = await makeEdgeEnv({
      ALLOW_UNAUTHENTICATED_ACCESS: undefined,
      APP_ACCESS_TOKEN: "top-secret-token",
    });
    const loginRes = await handleFetch(
      new Request("https://analytics.example.test/api/auth/token-login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: "https://analytics.example.test",
        },
        body: JSON.stringify({ token: "top-secret-token" }),
      }),
      tokenEnv,
    );
    expect(loginRes.status).toBe(200);
    const cookie = loginRes.headers.get("Set-Cookie")!.split(";")[0]!;

    const csrfRes = await handleFetch(
      new Request("https://analytics.example.test/api/sites", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          Origin: "https://evil.example.test",
        },
        body: JSON.stringify({ name: "CSRF Site" }),
      }),
      tokenEnv,
    );
    expect(csrfRes.status).toBe(403);

    const okRes = await handleFetch(
      new Request("https://analytics.example.test/api/sites", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Cookie: cookie,
          Origin: "https://analytics.example.test",
        },
        body: JSON.stringify({ name: "Legit Site" }),
      }),
      tokenEnv,
    );
    expect(okRes.status).toBe(201);
  });

  test("dual Cloudflare D1 binding parity: CRUD, beacon collection, rollups, stats, CSV/JSON export, retention pruning & deletion", async () => {
    let clockMs = Date.parse("2026-08-10T09:00:00.000Z");
    const { env } = await makeD1Env({ __NOW_MS__: () => clockMs });

    const createRes = await handleFetch(
      new Request("https://analytics.example.test/api/sites", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "D1 Site",
          site_key: "d1-site",
          domain: "d1.example.com",
          retention_days: 30,
        }),
      }),
      env,
    );
    expect(createRes.status).toBe(201);
    const { site } = (await createRes.json()) as { site: { id: string } };

    // Duplicate site_key returns 409 on D1
    const dupRes = await handleFetch(
      new Request("https://analytics.example.test/api/sites", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "Dup", site_key: "d1-site" }),
      }),
      env,
    );
    expect(dupRes.status).toBe(409);

    // Collect 2 hits
    const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36";
    for (const p of ["/", "/docs"]) {
      const r = await handleFetch(
        new Request("https://analytics.example.test/api/collect", {
          method: "POST",
          headers: { "Content-Type": "application/json", "User-Agent": ua, "CF-Connecting-IP": "198.51.100.5" },
          body: JSON.stringify({ site: "d1-site", path: p, referrer: "https://search.example.org/q" }),
        }),
        env,
      );
      expect(r.status).toBe(204);
    }

    // Stats on D1
    const statsRes = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${site.id}/stats?range=30d`),
      env,
    );
    expect(statsRes.status).toBe(200);
    const stats = (await statsRes.json()) as {
      summary: { pageviews: number; unique_visitors: number };
      devices: { by_os: { name: string }[] };
    };
    expect(stats.summary.pageviews).toBe(2);
    expect(stats.summary.unique_visitors).toBe(1);
    expect(stats.devices.by_os[0]?.name).toBe("Windows");

    // CSV & JSON export on D1
    const csvRes = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${site.id}/export?range=30d&format=csv`),
      env,
    );
    expect(csvRes.status).toBe(200);
    expect(await csvRes.text()).toContain("/docs");

    const jsonRes = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${site.id}/export?range=30d&format=json`),
      env,
    );
    expect(jsonRes.status).toBe(200);
    const jsonExp = (await jsonRes.json()) as { exported_count: number; has_more: boolean };
    expect(jsonExp.exported_count).toBe(2);
    expect(jsonExp.has_more).toBe(false);

    // Retention prune on D1 after advancing 45 days
    clockMs += 45 * 86_400_000;
    const pruneRes = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${site.id}/prune`, { method: "POST" }),
      env,
    );
    expect(pruneRes.status).toBe(200);
    const pruned = (await pruneRes.json()) as { deleted_events: number; deleted_salts: number };
    expect(pruned.deleted_events).toBe(2);
    expect(pruned.deleted_salts).toBe(1);

    // Delete site on D1
    const delRes = await handleFetch(
      new Request(`https://analytics.example.test/api/sites/${site.id}`, { method: "DELETE" }),
      env,
    );
    expect(delRes.status).toBe(200);
  });
});
