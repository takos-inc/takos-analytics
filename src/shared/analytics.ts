/**
 * Shared pure-TypeScript privacy, validation, User-Agent family parsing,
 * URL/UTM sanitization, time-range bucketing, and OWASP formula-safe CSV utilities.
 * Zero node:* or bun:* imports.
 */

export const VALID_TIME_RANGES = ["24h", "7d", "30d", "90d"] as const;
export type TimeRange = (typeof VALID_TIME_RANGES)[number];

export const DIRECT_REFERRER_KEY = "(direct)";

export type DeviceType = "desktop" | "mobile" | "tablet" | "other";

export interface UserAgentInfo {
  readonly isBot: boolean;
  readonly device_type: DeviceType;
  readonly os_family: string;
  readonly browser_family: string;
  readonly family_key: string;
}

export interface NormalizedCollectTarget {
  readonly path: string;
  readonly pageHost: string | null;
  readonly pageOrigin: string | null;
  readonly utm_source: string;
  readonly utm_medium: string;
  readonly utm_campaign: string;
}

export interface ExportEventRow {
  readonly created_at: string;
  readonly path: string;
  readonly referrer_host: string;
  readonly utm_source: string;
  readonly utm_medium: string;
  readonly utm_campaign: string;
  readonly device_type: string;
  readonly os_family: string;
  readonly browser_family: string;
}

// Separate non-global detection regex (never stateful lastIndex!) and global stripping regex (P3-01)
const HAS_CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/u;
const STRIP_CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/gu;

/**
 * Detects unpaired UTF-16 surrogate code units.
 */
export function hasLoneSurrogate(input: string): boolean {
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = input.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++;
        continue;
      }
      return true;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

/**
 * Safely truncates a string by Unicode code points without splitting surrogate pairs.
 */
export function truncateCodePoints(input: string, maxCodePoints: number): string {
  if (maxCodePoints <= 0) return "";
  let count = 0;
  let end = 0;
  for (const ch of input) {
    if (count >= maxCodePoints) break;
    end += ch.length;
    count++;
  }
  return input.slice(0, end);
}

/**
 * Strictly idempotent URL-safe site_key normalization:
 * lowercase ASCII letters, digits, hyphens, underscores (2..64 chars, alphanumeric start/end).
 */
export function normalizeSiteKey(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/gu, "-")
    .replace(/-+/gu, "-")
    .replace(/^[-_]+|[-_]+$/gu, "");
  const sliced = cleaned.slice(0, 64).replace(/^[-_]+|[-_]+$/gu, "");
  return sliced.length >= 2 ? sliced : "";
}

function isValidOriginHostname(hostname: string): boolean {
  if (!hostname || hostname.length > 253) return false;
  if (hostname.includes("*") || hostname.includes("%")) return false;
  if (hostname.startsWith("[") && hostname.endsWith("]")) {
    return /^\[[0-9a-f:.]+\]$/iu.test(hostname);
  }
  if (hostname.endsWith(".")) return false;
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/u.test(
    hostname.toLowerCase(),
  );
}

/**
 * Validates and normalizes an array of allowed origins (`https://example.com` or `http://localhost:3000`).
 * Strictly rejects wildcards, paths, queries, fragments, credentials, and non-http(s) schemes.
 */
export function normalizeAllowedOrigins(raw: unknown): {
  ok: true;
  origins: string[];
} | {
  ok: false;
  error: string;
} {
  if (raw === undefined || raw === null) {
    return { ok: true, origins: [] };
  }
  if (!Array.isArray(raw)) {
    return { ok: false, error: "allowed_origins must be an array of origin strings" };
  }
  if (raw.length > 50) {
    return { ok: false, error: "allowed_origins cannot contain more than 50 origins" };
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") {
      return { ok: false, error: "Every entry in allowed_origins must be a string" };
    }
    const trimmed = item.trim();
    if (!trimmed) continue;
    if (trimmed.length > 256 || hasLoneSurrogate(trimmed) || HAS_CONTROL_CHARS_RE.test(trimmed)) {
      return { ok: false, error: `Invalid origin in allowed_origins: "${trimmed.slice(0, 64)}"` };
    }
    if (trimmed.includes("*")) {
      return { ok: false, error: `Wildcard origins are not supported: "${trimmed}"` };
    }
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      return { ok: false, error: `Invalid origin URL: "${trimmed}"` };
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return { ok: false, error: `Allowed origin must use http:// or https://: "${trimmed}"` };
    }
    if (!isValidOriginHostname(parsed.hostname)) {
      return { ok: false, error: `Allowed origin has invalid hostname: "${trimmed}"` };
    }
    if (parsed.username !== "" || parsed.password !== "") {
      return { ok: false, error: `Allowed origin must not include credentials: "${trimmed}"` };
    }
    if (
      (parsed.pathname !== "/" && parsed.pathname !== "") ||
      parsed.search !== "" ||
      parsed.hash !== ""
    ) {
      return {
        ok: false,
        error: `Allowed origin must be a bare origin without path, query, or fragment: "${trimmed}"`,
      };
    }
    const canonical = parsed.origin.toLowerCase();
    if (!seen.has(canonical)) {
      seen.add(canonical);
      out.push(canonical);
    }
  }
  return { ok: true, origins: out };
}

/**
 * Extracts normalized hostnames from an array of canonical origin strings.
 */
export function extractHostsFromOrigins(origins: readonly string[]): string[] {
  const hosts: string[] = [];
  for (const origin of origins) {
    try {
      const h = new URL(origin).hostname.toLowerCase().replace(/\.+$/u, "");
      if (h) hosts.push(h);
    } catch {
      // Ignore malformed stored origins
    }
  }
  return hosts;
}

/**
 * Parses an incoming HTTP `Origin` header to canonical lowercase origin (`scheme://host[:port]`)
 * or returns null if absent/invalid/opaque (`"null"`).
 */
export function parseCanonicalOriginHeader(raw: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (
    !trimmed ||
    trimmed === "null" ||
    trimmed.length > 256 ||
    trimmed.includes("*") ||
    HAS_CONTROL_CHARS_RE.test(trimmed)
  ) {
    return null;
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    if (!isValidOriginHostname(parsed.hostname)) return null;
    if (parsed.username !== "" || parsed.password !== "") return null;
    if (
      (parsed.pathname !== "/" && parsed.pathname !== "") ||
      parsed.search !== "" ||
      parsed.hash !== ""
    ) {
      return null;
    }
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Sanitizes an optional UTM parameter value (`utm_source`, `utm_medium`, `utm_campaign`).
 */
export function sanitizeUtmValue(raw: unknown): string {
  if (typeof raw !== "string") return "";
  if (hasLoneSurrogate(raw)) return "";
  const cleaned = raw.replace(STRIP_CONTROL_CHARS_RE, "").trim();
  return truncateCodePoints(cleaned, 64);
}

/**
 * Normalizes a pathname: guarantees leading `/`, collapses repeated slashes,
 * removes trailing slash (except root `/`), strips control chars, and caps to 256 code points.
 */
export function normalizePathname(rawPath: string): string | null {
  if (hasLoneSurrogate(rawPath)) return null;
  let p = rawPath.replace(STRIP_CONTROL_CHARS_RE, "").trim();
  if (!p) return "/";
  const qIdx = p.indexOf("?");
  if (qIdx >= 0) p = p.slice(0, qIdx);
  const hIdx = p.indexOf("#");
  if (hIdx >= 0) p = p.slice(0, hIdx);
  if (!p.startsWith("/")) return null;
  p = p.replace(/\/{2,}/gu, "/");
  if (p.length > 1 && p.endsWith("/")) {
    p = p.slice(0, -1);
  }
  return truncateCodePoints(p, 256) || "/";
}

/**
 * Extracts normalized pathname + optional allowed UTM params from a collect payload,
 * stripping ALL other query parameters and fragments so sensitive URL parameters are never stored.
 */
export function normalizeCollectTarget(payload: {
  url?: unknown;
  path?: unknown;
  utm_source?: unknown;
  utm_medium?: unknown;
  utm_campaign?: unknown;
}): { ok: true; value: NormalizedCollectTarget } | { ok: false; error: string } {
  let pathname: string | null = null;
  let pageHost: string | null = null;
  let pageOrigin: string | null = null;
  let utmSource = "";
  let utmMedium = "";
  let utmCampaign = "";

  if (typeof payload.url === "string" && payload.url.trim().length > 0) {
    const rawUrl = payload.url.trim();
    if (rawUrl.length > 2048 || hasLoneSurrogate(rawUrl) || HAS_CONTROL_CHARS_RE.test(rawUrl)) {
      return { ok: false, error: "Invalid url field" };
    }
    if (rawUrl.startsWith("/")) {
      try {
        const parsed = new URL(rawUrl, "https://placeholder.invalid");
        pathname = normalizePathname(parsed.pathname);
        utmSource = sanitizeUtmValue(parsed.searchParams.get("utm_source"));
        utmMedium = sanitizeUtmValue(parsed.searchParams.get("utm_medium"));
        utmCampaign = sanitizeUtmValue(parsed.searchParams.get("utm_campaign"));
      } catch {
        return { ok: false, error: "Malformed relative url" };
      }
    } else {
      try {
        const parsed = new URL(rawUrl);
        if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
          return { ok: false, error: "url must use http:// or https://" };
        }
        pathname = normalizePathname(parsed.pathname);
        pageHost = parsed.hostname.toLowerCase().replace(/\.+$/u, "") || null;
        pageOrigin = parsed.origin.toLowerCase();
        utmSource = sanitizeUtmValue(parsed.searchParams.get("utm_source"));
        utmMedium = sanitizeUtmValue(parsed.searchParams.get("utm_medium"));
        utmCampaign = sanitizeUtmValue(parsed.searchParams.get("utm_campaign"));
      } catch {
        return { ok: false, error: "Malformed url" };
      }
    }
  } else if (typeof payload.path === "string" && payload.path.trim().length > 0) {
    const rawPath = payload.path.trim();
    if (rawPath.length > 1024 || hasLoneSurrogate(rawPath)) {
      return { ok: false, error: "Invalid path field" };
    }
    pathname = normalizePathname(rawPath);
  } else {
    return { ok: false, error: "url or path is required" };
  }

  if (!pathname) {
    return { ok: false, error: "path must start with '/'" };
  }

  if (!utmSource) utmSource = sanitizeUtmValue(payload.utm_source);
  if (!utmMedium) utmMedium = sanitizeUtmValue(payload.utm_medium);
  if (!utmCampaign) utmCampaign = sanitizeUtmValue(payload.utm_campaign);

  return {
    ok: true,
    value: {
      path: pathname,
      pageHost,
      pageOrigin,
      utm_source: utmSource,
      utm_medium: utmMedium,
      utm_campaign: utmCampaign,
    },
  };
}

/**
 * Extracts only the normalized lowercase external referrer hostname (never paths/queries).
 * Drops self-referrals (matching `selfHosts`) and non-http(s) schemes.
 */
export function normalizeReferrerHost(
  rawReferrer: unknown,
  selfHosts: readonly (string | null | undefined)[],
): string {
  if (typeof rawReferrer !== "string") return "";
  const trimmed = rawReferrer.trim();
  if (
    !trimmed ||
    trimmed.length > 2048 ||
    hasLoneSurrogate(trimmed) ||
    HAS_CONTROL_CHARS_RE.test(trimmed)
  ) {
    return "";
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return "";
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return "";
  }
  const host = parsed.hostname.toLowerCase().replace(/\.+$/u, "");
  if (!host || host.length > 128) return "";

  const normalizedSelf = new Set(
    selfHosts
      .filter((h): h is string => typeof h === "string" && h.trim().length > 0)
      .map((h) => h.trim().toLowerCase().replace(/\.+$/u, "")),
  );
  if (normalizedSelf.has(host)) return "";
  return host;
}

const BOT_UA_RE =
  /(?:bot\b|crawler|spider|slurp|bingpreview|mediapartners-google|googleother|google-inspectiontool|adsbot|facebookexternalhit|facebot|twitterbot|linkedinbot|discordbot|slackbot|whatsapp|telegrambot|applebot|yandex|baiduspider|duckduckbot|semrush|ahrefs|mj12bot|dotbot|petalbot|bytespider|gptbot|claudebot|claude-web|anthropic-ai|ccbot|oai-searchbot|perplexitybot|headlesschrome|phantomjs|puppeteer|playwright|selenium|webdriver|curl\/|wget\/|python-requests|python-urllib|httpx\/|aiohttp|go-http-client|axios\/|node-fetch|undici|okhttp|libwww-perl|scrapy|java\/|apache-httpclient|uptimerobot|pingdom|statuscake|datadog|newrelicpinger|lighthouse|pagespeed|gtmetrix|k6\/|wrk\/|ab\/)/iu;

/**
 * Classifies a User-Agent string into bot flag + coarse privacy-preserving families
 * (`device_type`, `os_family`, `browser_family`). Never returns or stores the raw UA string.
 */
export function parseUserAgent(rawUa: string | null | undefined): UserAgentInfo {
  const ua = (rawUa ?? "").trim();
  if (!ua) {
    return {
      isBot: false,
      device_type: "other",
      os_family: "Other",
      browser_family: "Other",
      family_key: "other|Other|Other",
    };
  }
  if (BOT_UA_RE.test(ua)) {
    return {
      isBot: true,
      device_type: "other",
      os_family: "Bot",
      browser_family: "Bot",
      family_key: "bot|Bot|Bot",
    };
  }

  const lower = ua.toLowerCase();

  let device_type: DeviceType = "desktop";
  if (/ipad|tablet|playbook|silk|(?:android(?!.*mobile))/iu.test(lower)) {
    device_type = "tablet";
  } else if (/iphone|ipod|android.*mobile|windows phone|blackberry|mobile|opera mini|iemobile/iu.test(lower)) {
    device_type = "mobile";
  } else if (!/(windows|macintosh|mac os x|linux|cros|x11)/iu.test(lower)) {
    device_type = "other";
  }

  let os_family = "Other";
  if (/iphone|ipad|ipod/iu.test(lower)) {
    os_family = "iOS";
  } else if (/android/iu.test(lower)) {
    os_family = "Android";
  } else if (/windows/iu.test(lower)) {
    os_family = "Windows";
  } else if (/macintosh|mac os x/iu.test(lower)) {
    os_family = "macOS";
  } else if (/cros/iu.test(lower)) {
    os_family = "ChromeOS";
  } else if (/linux|x11/iu.test(lower)) {
    os_family = "Linux";
  }

  let browser_family = "Other";
  if (/edg\/|edga\/|edgios\//iu.test(lower)) {
    browser_family = "Edge";
  } else if (/opr\/|opera/iu.test(lower)) {
    browser_family = "Opera";
  } else if (/brave/iu.test(lower)) {
    browser_family = "Brave";
  } else if (/firefox\/|fxios\//iu.test(lower)) {
    browser_family = "Firefox";
  } else if (/chrome\/|crios\//iu.test(lower)) {
    browser_family = "Chrome";
  } else if (/safari\//iu.test(lower)) {
    browser_family = "Safari";
  }

  return {
    isBot: false,
    device_type,
    os_family,
    browser_family,
    family_key: `${device_type}|${os_family}|${browser_family}`,
  };
}

/**
 * Formats a Date (or epoch ms) into UTC `YYYY-MM-DD`.
 */
export function formatUtcDay(dateOrMs: Date | number): string {
  const d = typeof dateOrMs === "number" ? new Date(dateOrMs) : dateOrMs;
  return d.toISOString().slice(0, 10);
}

/**
 * Formats a Date (or epoch ms) into UTC hour bucket `YYYY-MM-DDTHH:00:00Z`.
 */
export function formatUtcHour(dateOrMs: Date | number): string {
  const d = typeof dateOrMs === "number" ? new Date(dateOrMs) : dateOrMs;
  return `${d.toISOString().slice(0, 13)}:00:00Z`;
}

/**
 * Subtracts `days` calendar UTC days from a given UTC timestamp.
 */
export function subtractUtcDays(nowMs: number, days: number): string {
  const d = new Date(nowMs);
  d.setUTCHours(0, 0, 0, 0);
  d.setUTCDate(d.getUTCDate() - days);
  return d.toISOString().slice(0, 10);
}

export function normalizeTimeRange(raw: string | null | undefined): TimeRange {
  if (raw && (VALID_TIME_RANGES as readonly string[]).includes(raw)) {
    return raw as TimeRange;
  }
  return "7d";
}

/**
 * Generates deterministic zero-filled UTC buckets for the requested time range:
 * - `24h`: exact rolling 24.00 hours (`nowMs - 86_400_000 .. nowMs`), bucketed by UTC hour
 * - `7d` / `30d` / `90d`: inclusive UTC calendar day windows ending today
 */
export function buildTimeRangeWindow(range: TimeRange, nowMs = Date.now()): {
  readonly range: TimeRange;
  readonly fromIso: string;
  readonly toIso: string;
  readonly startDay: string;
  readonly endDay: string;
  readonly buckets: readonly { readonly bucket: string; readonly label: string }[];
} {
  const now = new Date(nowMs);
  if (range === "24h") {
    const fromMs = nowMs - 24 * 3_600_000;
    const fromDate = new Date(fromMs);
    const firstHourMs = Date.UTC(
      fromDate.getUTCFullYear(),
      fromDate.getUTCMonth(),
      fromDate.getUTCDate(),
      fromDate.getUTCHours(),
      0,
      0,
      0,
    );
    const lastHourMs = Date.UTC(
      now.getUTCFullYear(),
      now.getUTCMonth(),
      now.getUTCDate(),
      now.getUTCHours(),
      0,
      0,
      0,
    );
    const buckets: { bucket: string; label: string }[] = [];
    for (let t = firstHourMs; t <= lastHourMs; t += 3_600_000) {
      const iso = formatUtcHour(t);
      buckets.push({ bucket: iso, label: `${iso.slice(11, 13)}:00` });
    }
    return {
      range,
      fromIso: fromDate.toISOString(),
      toIso: now.toISOString(),
      startDay: formatUtcDay(fromDate),
      endDay: formatUtcDay(now),
      buckets,
    };
  }

  const numDays = range === "7d" ? 7 : range === "30d" ? 30 : 90;
  const todayUtc = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  const startUtc = new Date(todayUtc.getTime() - (numDays - 1) * 86_400_000);
  const buckets: { bucket: string; label: string }[] = [];
  for (let i = 0; i < numDays; i++) {
    const t = new Date(startUtc.getTime() + i * 86_400_000);
    const day = formatUtcDay(t);
    buckets.push({ bucket: day, label: day.slice(5) });
  }
  return {
    range,
    fromIso: startUtc.toISOString(),
    toIso: now.toISOString(),
    startDay: formatUtcDay(startUtc),
    endDay: formatUtcDay(todayUtc),
    buckets,
  };
}

/**
 * OWASP CSV formula-injection neutralization + RFC 4180 escaping.
 * Neutralizes any cell whose value starts with `=`, `+`, `-`, `@`, `\t`, or `\r`
 * (including after leading whitespace) by prefixing a single quote `'`.
 */
export function neutralizeCsvCell(value: string | number | boolean | null | undefined): string {
  if (value === null || value === undefined) return "";
  let text = String(value);
  const trimmedLeading = text.replace(/^[ \t\r\n]+/u, "");
  if (
    /^[\t\r]/u.test(text) ||
    /^[=+\-@]/u.test(text) ||
    /^[=+\-@]/u.test(trimmedLeading)
  ) {
    text = `'${text}`;
  }
  const needsQuote = /[",\r\n\t]/u.test(text) || text.startsWith("'");
  if (!needsQuote) return text;
  return `"${text.replace(/"/gu, '""')}"`;
}

export const CSV_EXPORT_HEADERS = [
  "created_at",
  "path",
  "referrer",
  "utm_source",
  "utm_medium",
  "utm_campaign",
  "device",
  "os",
  "browser",
] as const;

export function renderEventsCsvHeader(): string {
  return `${CSV_EXPORT_HEADERS.map((h) => neutralizeCsvCell(h)).join(",")}\r\n`;
}

export function renderEventCsvRow(row: ExportEventRow): string {
  const cells = [
    row.created_at,
    row.path,
    row.referrer_host || DIRECT_REFERRER_KEY,
    row.utm_source,
    row.utm_medium,
    row.utm_campaign,
    row.device_type,
    row.os_family,
    row.browser_family,
  ];
  return `${cells.map((c) => neutralizeCsvCell(c)).join(",")}\r\n`;
}

export function buildEmbedSnippet(origin: string, siteKey: string): string {
  const cleanOrigin = origin.replace(/\/+$/u, "");
  return `<script defer src="${cleanOrigin}/t.js" data-site="${siteKey}"></script>`;
}
