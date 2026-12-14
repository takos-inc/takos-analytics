/**
 * Transactional SQLite repository layer for Takos Analytics.
 * Powered by `@takos-inc/edge-kit/sqlite` (dual Edge SQLiteDatabase/1.0.0 + Cloudflare D1).
 *
 * Privacy, consistency & performance invariants:
 * - Daily rotating cryptographic salts (`daily_salts`, WebCrypto `crypto.getRandomValues`)
 * - Zero raw IP addresses, zero full User-Agents, zero non-UTM query strings stored
 * - Atomic 10-statement hit ingestion into `events` + pre-aggregated rollup tables
 * - Single-transaction snapshot reads (`db.transaction`) across summary, charts, pages, referrers & devices
 * - Immediate per-site retention visibility cutoff (`min_visible_day` + `retention_days`) enforced on all reads & exports
 * - Atomic SQLite lease (`prune_lease_until`) preventing duplicate concurrent piggyback pruning
 * - O(log N) row-value keyset export pagination (`(created_at, id) < (?, ?)`) with explicit D1 query budgets
 */

import {
  createEdgeSqliteClient,
  type AnySqliteBinding,
  type EdgeSqlValue,
} from "@takos-inc/edge-kit/sqlite";
import {
  buildTimeRangeWindow,
  DIRECT_REFERRER_KEY,
  formatUtcDay,
  formatUtcHour,
  hasLoneSurrogate,
  normalizeAllowedOrigins,
  normalizeSiteKey,
  subtractUtcDays,
  truncateCodePoints,
  type DeviceType,
  type ExportEventRow,
  type TimeRange,
} from "../shared/analytics";

export class ConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConflictError";
  }
}

export class ValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ValidationError";
  }
}

export interface SiteRecord {
  id: string;
  site_key: string;
  name: string;
  domain: string;
  allowed_origins: string[];
  respect_dnt: boolean;
  respect_gpc: boolean;
  retention_days: number;
  rate_limit_per_minute: number;
  is_active: boolean;
  min_visible_day: string;
  last_pruned_day: string;
  prune_lease_until: number;
  revision: number;
  pageviews_30d?: number;
  visitors_30d?: number;
  created_at: string;
  updated_at: string;
}

export interface PageStat {
  path: string;
  pageviews: number;
  unique_visitors: number;
}

export interface ReferrerStat {
  referrer: string;
  pageviews: number;
  unique_visitors: number;
}

export interface BreakdownStat {
  name: string;
  pageviews: number;
  unique_visitors: number;
}

export interface TimeseriesBucket {
  bucket: string;
  label: string;
  pageviews: number;
  unique_visitors: number;
}

export interface SiteStatsSummary {
  pageviews: number;
  unique_visitors: number;
  unique_visitors_scope: "daily_visitor_days";
  bounce_rate: number;
  avg_pages_per_visitor: number;
  top_page: string | null;
}

export interface SiteStatsResponse {
  site: {
    id: string;
    site_key: string;
    name: string;
    domain: string;
  };
  range: TimeRange;
  from: string;
  to: string;
  summary: SiteStatsSummary;
  timeseries: TimeseriesBucket[];
  top_pages: PageStat[];
  top_referrers: ReferrerStat[];
  devices: {
    by_device: BreakdownStat[];
    by_os: BreakdownStat[];
    by_browser: BreakdownStat[];
  };
}

export interface PruneResult {
  cutoff_day: string;
  deleted_events: number;
  deleted_rollups: number;
  deleted_salts: number;
  has_more_site_rows: boolean;
  has_more_salts: boolean;
  has_more: boolean;
}

interface RawSiteRow {
  id: string;
  site_key: string;
  name: string;
  domain: string;
  allowed_origins_json: string;
  respect_dnt: number;
  respect_gpc: number;
  retention_days: number;
  rate_limit_per_minute: number;
  is_active: number;
  min_visible_day: string;
  last_pruned_day: string;
  prune_lease_until: number;
  revision: number;
  pageviews_30d?: number;
  visitors_30d?: number;
  created_at: string;
  updated_at: string;
}

export interface RawExportEventRow extends ExportEventRow {
  id: string;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/u;

// 500 rows worst-case (~1.1 MiB) stays safely under Edge 8 MiB envelope while keeping
// 30 batches (15,000 events/request) comfortably below D1 Free's 50-query invocation cap.
export const EXPORT_BATCH_SIZE = 500;
export const MAX_EXPORT_BATCHES = 30;

const SITE_SELECT_COLS = `id, site_key, name, domain, allowed_origins_json,
  respect_dnt, respect_gpc, retention_days, rate_limit_per_minute,
  is_active, min_visible_day, last_pruned_day, prune_lease_until,
  revision, created_at, updated_at`;

function parseOriginsJson(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((v): v is string => typeof v === "string")
      : [];
  } catch {
    return [];
  }
}

function rowToSite(row: RawSiteRow): SiteRecord {
  const site: SiteRecord = {
    id: row.id,
    site_key: row.site_key,
    name: row.name,
    domain: row.domain ?? "",
    allowed_origins: parseOriginsJson(row.allowed_origins_json),
    respect_dnt: Number(row.respect_dnt) === 1,
    respect_gpc: Number(row.respect_gpc) === 1,
    retention_days: Number(row.retention_days ?? 90),
    rate_limit_per_minute: Number(row.rate_limit_per_minute ?? 120),
    is_active: Number(row.is_active) === 1,
    min_visible_day: row.min_visible_day ?? "",
    last_pruned_day: row.last_pruned_day ?? "",
    prune_lease_until: Number(row.prune_lease_until ?? 0),
    revision: Number(row.revision ?? 1),
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
  if (row.pageviews_30d !== undefined) {
    site.pageviews_30d = Number(row.pageviews_30d);
  }
  if (row.visitors_30d !== undefined) {
    site.visitors_30d = Number(row.visitors_30d);
  }
  return site;
}

/**
 * Computes the effective earliest visible UTC day (`YYYY-MM-DD`) for a site,
 * enforcing both `retention_days` and any prior `min_visible_day` watermark immediately
 * across all statistics, top pages, referrers, and exports (even on paused sites or partial prunes).
 */
export function getEffectiveMinVisibleDay(site: Pick<SiteRecord, "retention_days" | "min_visible_day">, nowMs: number): string {
  const retentionCutoff = subtractUtcDays(nowMs, site.retention_days);
  return site.min_visible_day && site.min_visible_day > retentionCutoff
    ? site.min_visible_day
    : retentionCutoff;
}

export function clampLimit(raw: unknown, fallback = 25, max = 50): number {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw) : NaN;
  if (!Number.isFinite(n)) return fallback;
  return Math.max(1, Math.min(max, Math.floor(n)));
}

export function clampOffset(raw: unknown, max = 100_000): number {
  const n = typeof raw === "number" ? raw : typeof raw === "string" ? Number(raw) : NaN;
  if (!Number.isFinite(n) || n < 0) return 0;
  return Math.min(max, Math.floor(n));
}

function validateSafeText(raw: string, fieldName: string, maxCodePoints: number): string {
  if (hasLoneSurrogate(raw)) {
    throw new ValidationError(`${fieldName} contains invalid UTF-16 surrogate code units`);
  }
  return truncateCodePoints(raw.trim(), maxCodePoints);
}

function normalizeOptionalDomain(raw: unknown): string {
  if (raw === undefined || raw === null) return "";
  if (typeof raw !== "string") {
    throw new ValidationError("domain must be a string");
  }
  const trimmed = raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//u, "")
    .replace(/\/.*$/u, "")
    .replace(/\.+$/u, "");
  if (!trimmed) return "";
  if (trimmed.length > 253 || !DOMAIN_RE.test(trimmed)) {
    throw new ValidationError("domain must be a valid hostname (e.g. example.com)");
  }
  return trimmed;
}

function normalizeBooleanField(raw: unknown, fieldName: string, fallback: boolean): boolean {
  if (raw === undefined || raw === null) return fallback;
  if (typeof raw !== "boolean") {
    throw new ValidationError(`${fieldName} must be a boolean`);
  }
  return raw;
}

function normalizeRetentionDays(raw: unknown, fallback = 90): number {
  if (raw === undefined || raw === null) return fallback;
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 7 || raw > 3650) {
    throw new ValidationError("retention_days must be an integer between 7 and 3650");
  }
  return raw;
}

function normalizeRateLimitPerMinute(raw: unknown, fallback = 120): number {
  if (raw === undefined || raw === null) return fallback;
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 10 || raw > 5000) {
    throw new ValidationError("rate_limit_per_minute must be an integer between 10 and 5000");
  }
  return raw;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(input));
  return bytesToHex(new Uint8Array(digest));
}

function randomHex(byteLength = 32): string {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(byteLength)));
}

function base64UrlEncodeStr(input: string): string {
  const bytes = textEncoder.encode(input);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

function base64UrlDecodeStr(input: string): string | null {
  try {
    const padded = input.replace(/-/gu, "+").replace(/_/gu, "/") + "===".slice((input.length + 3) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return textDecoder.decode(out);
  } catch {
    return null;
  }
}

export function encodeEventExportCursor(createdAt: string, id: string): string {
  return base64UrlEncodeStr(JSON.stringify([createdAt, id]));
}

export function decodeEventExportCursor(cursor: string): { createdAt: string; id: string } | null {
  const trimmed = cursor.trim();
  if (!trimmed || trimmed.length > 512) return null;
  const decoded = base64UrlDecodeStr(trimmed);
  if (!decoded) return null;
  try {
    const parsed = JSON.parse(decoded);
    if (
      Array.isArray(parsed) &&
      parsed.length === 2 &&
      typeof parsed[0] === "string" &&
      typeof parsed[1] === "string" &&
      parsed[0].length > 0 &&
      parsed[0].length <= 64 &&
      parsed[1].length > 0 &&
      parsed[1].length <= 64
    ) {
      return { createdAt: parsed[0], id: parsed[1] };
    }
    return null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Sites CRUD
// ---------------------------------------------------------------------------

/**
 * Resolves exact UUID `id` first before falling back to `site_key` lookup so namespaces never collide.
 */
export async function findSiteByIdOrKey(
  binding: AnySqliteBinding,
  idOrKey: string,
): Promise<SiteRecord | null> {
  const trimmed = idOrKey.trim();
  if (!trimmed) return null;
  const db = createEdgeSqliteClient(binding);

  const byId = await db.queryFirst<RawSiteRow>(
    `SELECT ${SITE_SELECT_COLS} FROM sites WHERE id = ? LIMIT 1`,
    [trimmed],
  );
  if (byId) return rowToSite(byId);

  const normalized = normalizeSiteKey(trimmed);
  const byKey = await db.queryFirst<RawSiteRow>(
    `SELECT ${SITE_SELECT_COLS} FROM sites WHERE site_key = ? LIMIT 1`,
    [normalized || trimmed],
  );
  return byKey ? rowToSite(byKey) : null;
}

export async function findSiteByKey(
  binding: AnySqliteBinding,
  siteKey: string,
): Promise<SiteRecord | null> {
  const normalized = normalizeSiteKey(siteKey);
  if (!normalized) return null;
  const db = createEdgeSqliteClient(binding);
  const row = await db.queryFirst<RawSiteRow>(
    `SELECT ${SITE_SELECT_COLS} FROM sites WHERE site_key = ? LIMIT 1`,
    [normalized],
  );
  return row ? rowToSite(row) : null;
}

/**
 * Snapshot-consistent paginated site listing with retention-aware 30-day summary counters.
 */
export async function listSites(
  binding: AnySqliteBinding,
  options: { limit?: number; offset?: number; nowMs?: number } = {},
): Promise<{ sites: SiteRecord[]; total: number; limit: number; offset: number }> {
  const db = createEdgeSqliteClient(binding);
  const limit = clampLimit(options.limit, 50, 50);
  const offset = clampOffset(options.offset);
  const nowMs = options.nowMs ?? Date.now();
  const todayDay = formatUtcDay(nowMs);
  const cutoff30d = subtractUtcDays(nowMs, 29);

  const txResults = await db.transaction([
    { sql: "SELECT COUNT(*) AS cnt FROM sites", params: [] },
    {
      sql: `SELECT s.id, s.site_key, s.name, s.domain, s.allowed_origins_json,
                   s.respect_dnt, s.respect_gpc, s.retention_days, s.rate_limit_per_minute,
                   s.is_active, s.min_visible_day, s.last_pruned_day, s.prune_lease_until,
                   s.revision, s.created_at, s.updated_at,
                   COALESCE((
                     SELECT SUM(dv.pageviews)
                     FROM daily_visitors dv
                     WHERE dv.site_id = s.id
                       AND dv.day >= ?
                       AND dv.day >= s.min_visible_day
                       AND dv.day >= date(?, '-' || s.retention_days || ' days')
                       AND dv.day <= ?
                   ), 0) AS pageviews_30d,
                   COALESCE((
                     SELECT COUNT(*)
                     FROM daily_visitors dv
                     WHERE dv.site_id = s.id
                       AND dv.day >= ?
                       AND dv.day >= s.min_visible_day
                       AND dv.day >= date(?, '-' || s.retention_days || ' days')
                       AND dv.day <= ?
                   ), 0) AS visitors_30d
            FROM sites s
            ORDER BY s.updated_at DESC, s.id ASC
            LIMIT ? OFFSET ?`,
      params: [cutoff30d, todayDay, todayDay, cutoff30d, todayDay, todayDay, limit, offset],
    },
  ]);

  const countRow = txResults[0]?.rows[0] as { cnt?: number } | undefined;
  const rows = (txResults[1]?.rows ?? []) as unknown as RawSiteRow[];

  return {
    sites: rows.map(rowToSite),
    total: Number(countRow?.cnt ?? 0),
    limit,
    offset,
  };
}

export interface CreateSiteInput {
  name: string;
  site_key?: string;
  domain?: string;
  allowed_origins?: unknown;
  respect_dnt?: unknown;
  respect_gpc?: unknown;
  retention_days?: unknown;
  rate_limit_per_minute?: unknown;
  is_active?: unknown;
}

export async function createSite(
  binding: AnySqliteBinding,
  input: CreateSiteInput,
  nowMs = Date.now(),
): Promise<SiteRecord> {
  const name = validateSafeText(input.name ?? "", "Site name", 160);
  if (!name) throw new ValidationError("Site name is required");

  let siteKey: string;
  if (typeof input.site_key === "string" && input.site_key.trim().length > 0) {
    siteKey = normalizeSiteKey(input.site_key);
    if (!siteKey) {
      throw new ValidationError(
        "site_key must contain 2-64 lowercase letters, digits, hyphens, or underscores",
      );
    }
  } else {
    const derived = normalizeSiteKey(input.domain || name);
    siteKey = derived || `site-${(await sha256Hex(`${name}:${nowMs}:${randomHex(4)}`)).slice(0, 8)}`;
  }
  if (UUID_RE.test(siteKey)) {
    throw new ValidationError("site_key cannot be UUID-shaped");
  }

  const domain = normalizeOptionalDomain(input.domain);
  const originsRes = normalizeAllowedOrigins(input.allowed_origins);
  if (!originsRes.ok) throw new ValidationError(originsRes.error);

  const respectDnt = normalizeBooleanField(input.respect_dnt, "respect_dnt", false);
  const respectGpc = normalizeBooleanField(input.respect_gpc, "respect_gpc", true);
  const retentionDays = normalizeRetentionDays(input.retention_days, 90);
  const rateLimitPerMinute = normalizeRateLimitPerMinute(input.rate_limit_per_minute, 120);
  const isActive = normalizeBooleanField(input.is_active, "is_active", true);

  const nowIso = new Date(nowMs).toISOString();
  const id = crypto.randomUUID();
  const db = createEdgeSqliteClient(binding);

  const txResults = await db.transaction([
    {
      sql: `INSERT INTO sites (
              id, site_key, name, domain, allowed_origins_json,
              respect_dnt, respect_gpc, retention_days, rate_limit_per_minute,
              is_active, min_visible_day, last_pruned_day, prune_lease_until,
              revision, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', 0, 1, ?, ?)
            ON CONFLICT(site_key) DO NOTHING
            RETURNING id`,
      params: [
        id,
        siteKey,
        name,
        domain,
        JSON.stringify(originsRes.origins),
        respectDnt ? 1 : 0,
        respectGpc ? 1 : 0,
        retentionDays,
        rateLimitPerMinute,
        isActive ? 1 : 0,
        nowIso,
        nowIso,
      ],
    },
  ]);

  if ((txResults[0]?.rows.length ?? 0) === 0) {
    throw new ConflictError(`A site with site_key "${siteKey}" already exists`);
  }

  return (await findSiteByIdOrKey(binding, id))!;
}

export interface UpdateSiteInput {
  name?: unknown;
  site_key?: unknown;
  domain?: unknown;
  allowed_origins?: unknown;
  respect_dnt?: unknown;
  respect_gpc?: unknown;
  retention_days?: unknown;
  rate_limit_per_minute?: unknown;
  is_active?: unknown;
  expected_revision?: unknown;
}

export async function updateSite(
  binding: AnySqliteBinding,
  idOrKey: string,
  input: UpdateSiteInput,
  nowMs = Date.now(),
): Promise<SiteRecord | null> {
  // Validate revision shape strictly before touching the database (P2-13)
  let expectedRevision: number | undefined;
  if (input.expected_revision !== undefined) {
    if (
      typeof input.expected_revision !== "number" ||
      !Number.isInteger(input.expected_revision) ||
      input.expected_revision < 1
    ) {
      throw new ValidationError("expected_revision must be a positive integer");
    }
    expectedRevision = input.expected_revision;
  }

  const existing = await findSiteByIdOrKey(binding, idOrKey);
  if (!existing) return null;

  if (expectedRevision !== undefined && expectedRevision !== existing.revision) {
    throw new ConflictError("Site was modified concurrently; please reload and retry");
  }

  if (input.name !== undefined && typeof input.name !== "string") {
    throw new ValidationError("name must be a string");
  }
  if (input.site_key !== undefined && typeof input.site_key !== "string") {
    throw new ValidationError("site_key must be a string");
  }
  if (input.domain !== undefined && input.domain !== null && typeof input.domain !== "string") {
    throw new ValidationError("domain must be a string");
  }

  const name =
    input.name !== undefined ? validateSafeText(input.name, "Site name", 160) : existing.name;
  if (!name) throw new ValidationError("Site name cannot be empty");

  const siteKey =
    input.site_key !== undefined ? normalizeSiteKey(input.site_key) : existing.site_key;
  if (!siteKey) {
    throw new ValidationError(
      "site_key must contain 2-64 lowercase letters, digits, hyphens, or underscores",
    );
  }
  if (input.site_key !== undefined && UUID_RE.test(siteKey)) {
    throw new ValidationError("site_key cannot be UUID-shaped");
  }

  const domain =
    input.domain !== undefined ? normalizeOptionalDomain(input.domain) : existing.domain;

  let allowedOrigins = existing.allowed_origins;
  if (input.allowed_origins !== undefined) {
    const originsRes = normalizeAllowedOrigins(input.allowed_origins);
    if (!originsRes.ok) throw new ValidationError(originsRes.error);
    allowedOrigins = originsRes.origins;
  }

  const respectDnt =
    input.respect_dnt !== undefined
      ? normalizeBooleanField(input.respect_dnt, "respect_dnt", existing.respect_dnt)
      : existing.respect_dnt;
  const respectGpc =
    input.respect_gpc !== undefined
      ? normalizeBooleanField(input.respect_gpc, "respect_gpc", existing.respect_gpc)
      : existing.respect_gpc;
  const retentionDays =
    input.retention_days !== undefined
      ? normalizeRetentionDays(input.retention_days, existing.retention_days)
      : existing.retention_days;
  const rateLimitPerMinute =
    input.rate_limit_per_minute !== undefined
      ? normalizeRateLimitPerMinute(input.rate_limit_per_minute, existing.rate_limit_per_minute)
      : existing.rate_limit_per_minute;
  const isActive =
    input.is_active !== undefined
      ? normalizeBooleanField(input.is_active, "is_active", existing.is_active)
      : existing.is_active;

  const setParts: string[] = [];
  const setParams: EdgeSqlValue[] = [];
  if (input.name !== undefined) {
    setParts.push("name = ?");
    setParams.push(name);
  }
  if (input.site_key !== undefined) {
    setParts.push("site_key = ?");
    setParams.push(siteKey);
  }
  if (input.domain !== undefined) {
    setParts.push("domain = ?");
    setParams.push(domain);
  }
  if (input.allowed_origins !== undefined) {
    setParts.push("allowed_origins_json = ?");
    setParams.push(JSON.stringify(allowedOrigins));
  }
  if (input.respect_dnt !== undefined) {
    setParts.push("respect_dnt = ?");
    setParams.push(respectDnt ? 1 : 0);
  }
  if (input.respect_gpc !== undefined) {
    setParts.push("respect_gpc = ?");
    setParams.push(respectGpc ? 1 : 0);
  }
  if (input.retention_days !== undefined) {
    setParts.push("retention_days = ?");
    setParams.push(retentionDays);
    // Invalidate prune completion marker & lease whenever retention shrinks (P2-02)
    if (retentionDays < existing.retention_days) {
      setParts.push("last_pruned_day = ''", "prune_lease_until = 0");
    }
  }
  if (input.rate_limit_per_minute !== undefined) {
    setParts.push("rate_limit_per_minute = ?");
    setParams.push(rateLimitPerMinute);
  }
  if (input.is_active !== undefined) {
    setParts.push("is_active = ?");
    setParams.push(isActive ? 1 : 0);
  }

  // Reject empty updates so no-op PATCH/MCP calls never bump revision or reorder sites (P2-13)
  if (setParts.length === 0) {
    throw new ValidationError("At least one updatable site field must be provided");
  }

  const db = createEdgeSqliteClient(binding);

  if (siteKey !== existing.site_key) {
    const taken = await db.queryFirst<{ id: string }>(
      "SELECT id FROM sites WHERE site_key = ? AND id != ? LIMIT 1",
      [siteKey, existing.id],
    );
    if (taken) {
      throw new ConflictError(`A site with site_key "${siteKey}" already exists`);
    }
  }

  const nowIso = new Date(nowMs).toISOString();
  setParts.push("revision = revision + 1", "updated_at = ?");
  setParams.push(nowIso);

  try {
    const res = await db.execute(
      `UPDATE sites
       SET ${setParts.join(", ")}
       WHERE id = ? AND revision = ?`,
      [...setParams, existing.id, existing.revision],
    );
    if (res.rowsWritten === 0) {
      const stillThere = await findSiteByIdOrKey(binding, existing.id);
      if (!stillThere) return null;
      throw new ConflictError("Site was modified concurrently; please reload and retry");
    }
  } catch (err) {
    if (err instanceof ConflictError) throw err;
    if (siteKey !== existing.site_key) {
      const taken = await db.queryFirst<{ id: string }>(
        "SELECT id FROM sites WHERE site_key = ? AND id != ? LIMIT 1",
        [siteKey, existing.id],
      );
      if (taken) {
        throw new ConflictError(`A site with site_key "${siteKey}" already exists`);
      }
    }
    throw err;
  }

  return (await findSiteByIdOrKey(binding, existing.id))!;
}

export async function deleteSite(
  binding: AnySqliteBinding,
  idOrKey: string,
): Promise<SiteRecord | null> {
  const existing = await findSiteByIdOrKey(binding, idOrKey);
  if (!existing) return null;
  const db = createEdgeSqliteClient(binding);
  await db.transaction([
    { sql: "DELETE FROM events WHERE site_id = ?", params: [existing.id] },
    { sql: "DELETE FROM hourly_visitors WHERE site_id = ?", params: [existing.id] },
    { sql: "DELETE FROM hourly_stats WHERE site_id = ?", params: [existing.id] },
    { sql: "DELETE FROM daily_visitors WHERE site_id = ?", params: [existing.id] },
    { sql: "DELETE FROM daily_page_visitors WHERE site_id = ?", params: [existing.id] },
    { sql: "DELETE FROM daily_pages WHERE site_id = ?", params: [existing.id] },
    { sql: "DELETE FROM daily_referrer_visitors WHERE site_id = ?", params: [existing.id] },
    { sql: "DELETE FROM daily_referrers WHERE site_id = ?", params: [existing.id] },
    { sql: "DELETE FROM daily_device_visitors WHERE site_id = ?", params: [existing.id] },
    { sql: "DELETE FROM daily_devices WHERE site_id = ?", params: [existing.id] },
    { sql: "DELETE FROM sites WHERE id = ?", params: [existing.id] },
  ]);
  return existing;
}

// ---------------------------------------------------------------------------
// Daily Rotating Salt, Privacy-Preserving Hashing, Rate Limiting & Ingestion
// ---------------------------------------------------------------------------

/**
 * Atomically fetches or creates the UTC-day cryptographic salt via WebCrypto CSPRNG.
 * Race-free across concurrent Edge Worker isolates.
 */
export async function getOrCreateDailySalt(
  binding: AnySqliteBinding,
  utcDay: string,
  nowIso: string,
): Promise<string> {
  const db = createEdgeSqliteClient(binding);
  const candidateSalt = randomHex(32);

  const txResults = await db.transaction([
    {
      sql: `INSERT INTO daily_salts (day, salt_hex, created_at)
            VALUES (?, ?, ?)
            ON CONFLICT(day) DO NOTHING`,
      params: [utcDay, candidateSalt, nowIso],
    },
    {
      sql: "SELECT salt_hex FROM daily_salts WHERE day = ? LIMIT 1",
      params: [utcDay],
    },
  ]);

  const row = txResults[1]?.rows[0] as { salt_hex?: string } | undefined;
  if (!row?.salt_hex) {
    throw new Error("Failed to resolve daily cryptographic salt");
  }
  return row.salt_hex;
}

/**
 * Computes the daily pseudonymous visitor hash:
 *   SHA-256(daily_salt || "\0" || site_id || "\0" || client_ip || "\0" || user_agent_family)
 */
export async function computeVisitorHash(
  dailySaltHex: string,
  siteId: string,
  clientIp: string,
  uaFamilyKey: string,
): Promise<string> {
  const safeIp = clientIp.trim() || "no-ip";
  return sha256Hex(`${dailySaltHex}\0${siteId}\0${safeIp}\0${uaFamilyKey}`);
}

/**
 * Atomically checks and increments a fixed-minute per-(site, salted IP) rate limit bucket.
 * Prunes up to 200 expired buckets per call so the table remains bounded without write stalls.
 */
export async function checkAndConsumeRateLimit(
  binding: AnySqliteBinding,
  siteId: string,
  dailySaltHex: string,
  rawClientIp: string,
  limitPerMinute: number,
  nowMs = Date.now(),
): Promise<{ allowed: boolean; count: number; retryAfterSeconds: number }> {
  const db = createEdgeSqliteClient(binding);
  const nowSec = Math.floor(nowMs / 1000);
  const windowStart = Math.floor(nowSec / 60) * 60;
  const retryAfterSeconds = Math.max(1, windowStart + 60 - nowSec);

  const bucketKey = await sha256Hex(
    `${dailySaltHex}\0rl\0${siteId}\0${rawClientIp.trim() || "no-ip"}\0${windowStart}`,
  );

  const results = await db.transaction([
    {
      sql: `DELETE FROM rate_limits
            WHERE bucket_key IN (
              SELECT bucket_key FROM rate_limits WHERE window_start < ? LIMIT 200
            )`,
      params: [windowStart - 120],
    },
    {
      sql: `INSERT INTO rate_limits (bucket_key, window_start, count, updated_at)
            VALUES (?, ?, 1, ?)
            ON CONFLICT(bucket_key) DO UPDATE SET
              count = count + 1,
              updated_at = excluded.updated_at
            RETURNING count`,
      params: [bucketKey, windowStart, nowSec],
    },
  ]);

  const count = Number((results[1]?.rows[0] as { count?: number } | undefined)?.count ?? 1);
  return {
    allowed: count <= limitPerMinute,
    count,
    retryAfterSeconds,
  };
}

export interface RecordPageviewInput {
  site_id: string;
  visitor_hash: string;
  path: string;
  referrer_host: string;
  utm_source: string;
  utm_medium: string;
  utm_campaign: string;
  device_type: DeviceType;
  os_family: string;
  browser_family: string;
  nowMs?: number;
}

/**
 * Atomically records a pageview into `events` and updates all hourly/daily pre-aggregated
 * rollup tables inside a single 10-statement SQLite transaction using O(log N) PK existence checks.
 */
export async function recordPageview(
  binding: AnySqliteBinding,
  input: RecordPageviewInput,
): Promise<{ id: string; day: string; hour: string; created_at: string }> {
  const db = createEdgeSqliteClient(binding);
  const nowMs = input.nowMs ?? Date.now();
  const createdAt = new Date(nowMs).toISOString();
  const day = formatUtcDay(nowMs);
  const hour = formatUtcHour(nowMs);
  const id = crypto.randomUUID();
  const referrerKey = input.referrer_host || DIRECT_REFERRER_KEY;

  await db.transaction([
    {
      sql: `INSERT INTO events (
              id, site_id, day, hour, created_at, visitor_hash, path,
              referrer_host, utm_source, utm_medium, utm_campaign,
              device_type, os_family, browser_family
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      params: [
        id,
        input.site_id,
        day,
        hour,
        createdAt,
        input.visitor_hash,
        input.path,
        input.referrer_host,
        input.utm_source,
        input.utm_medium,
        input.utm_campaign,
        input.device_type,
        input.os_family,
        input.browser_family,
      ],
    },
    {
      sql: `INSERT INTO daily_visitors (site_id, day, visitor_hash, pageviews)
            VALUES (?, ?, ?, 1)
            ON CONFLICT(site_id, day, visitor_hash) DO UPDATE SET
              pageviews = pageviews + 1`,
      params: [input.site_id, day, input.visitor_hash],
    },
    {
      sql: `INSERT INTO hourly_stats (site_id, hour, day, pageviews, unique_visitors)
            VALUES (
              ?, ?, ?, 1,
              CASE WHEN EXISTS (
                SELECT 1 FROM hourly_visitors WHERE site_id = ? AND hour = ? AND visitor_hash = ?
              ) THEN 0 ELSE 1 END
            )
            ON CONFLICT(site_id, hour) DO UPDATE SET
              pageviews = pageviews + 1,
              unique_visitors = unique_visitors + excluded.unique_visitors`,
      params: [input.site_id, hour, day, input.site_id, hour, input.visitor_hash],
    },
    {
      sql: `INSERT INTO hourly_visitors (site_id, hour, day, visitor_hash)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(site_id, hour, visitor_hash) DO NOTHING`,
      params: [input.site_id, hour, day, input.visitor_hash],
    },
    {
      sql: `INSERT INTO daily_pages (site_id, day, path, pageviews, unique_visitors)
            VALUES (
              ?, ?, ?, 1,
              CASE WHEN EXISTS (
                SELECT 1 FROM daily_page_visitors
                WHERE site_id = ? AND day = ? AND path = ? AND visitor_hash = ?
              ) THEN 0 ELSE 1 END
            )
            ON CONFLICT(site_id, day, path) DO UPDATE SET
              pageviews = pageviews + 1,
              unique_visitors = unique_visitors + excluded.unique_visitors`,
      params: [input.site_id, day, input.path, input.site_id, day, input.path, input.visitor_hash],
    },
    {
      sql: `INSERT INTO daily_page_visitors (site_id, day, path, visitor_hash)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(site_id, day, path, visitor_hash) DO NOTHING`,
      params: [input.site_id, day, input.path, input.visitor_hash],
    },
    {
      sql: `INSERT INTO daily_referrers (site_id, day, referrer_host, pageviews, unique_visitors)
            VALUES (
              ?, ?, ?, 1,
              CASE WHEN EXISTS (
                SELECT 1 FROM daily_referrer_visitors
                WHERE site_id = ? AND day = ? AND referrer_host = ? AND visitor_hash = ?
              ) THEN 0 ELSE 1 END
            )
            ON CONFLICT(site_id, day, referrer_host) DO UPDATE SET
              pageviews = pageviews + 1,
              unique_visitors = unique_visitors + excluded.unique_visitors`,
      params: [
        input.site_id,
        day,
        referrerKey,
        input.site_id,
        day,
        referrerKey,
        input.visitor_hash,
      ],
    },
    {
      sql: `INSERT INTO daily_referrer_visitors (site_id, day, referrer_host, visitor_hash)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(site_id, day, referrer_host, visitor_hash) DO NOTHING`,
      params: [input.site_id, day, referrerKey, input.visitor_hash],
    },
    {
      sql: `INSERT INTO daily_devices (
              site_id, day, device_type, os_family, browser_family, pageviews, unique_visitors
            ) VALUES (
              ?, ?, ?, ?, ?, 1,
              CASE WHEN EXISTS (
                SELECT 1 FROM daily_device_visitors
                WHERE site_id = ? AND day = ? AND device_type = ? AND os_family = ?
                  AND browser_family = ? AND visitor_hash = ?
              ) THEN 0 ELSE 1 END
            )
            ON CONFLICT(site_id, day, device_type, os_family, browser_family) DO UPDATE SET
              pageviews = pageviews + 1,
              unique_visitors = unique_visitors + excluded.unique_visitors`,
      params: [
        input.site_id,
        day,
        input.device_type,
        input.os_family,
        input.browser_family,
        input.site_id,
        day,
        input.device_type,
        input.os_family,
        input.browser_family,
        input.visitor_hash,
      ],
    },
    {
      sql: `INSERT INTO daily_device_visitors (
              site_id, day, device_type, os_family, browser_family, visitor_hash
            ) VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(site_id, day, device_type, os_family, browser_family, visitor_hash) DO NOTHING`,
      params: [
        input.site_id,
        day,
        input.device_type,
        input.os_family,
        input.browser_family,
        input.visitor_hash,
      ],
    },
  ]);

  return { id, day, hour, created_at: createdAt };
}

// ---------------------------------------------------------------------------
// Snapshot-Consistent Analytics Queries (Retention-Clamped, Bounded)
// ---------------------------------------------------------------------------

export function resolveEffectiveWindow(site: Pick<SiteRecord, "retention_days" | "min_visible_day">, range: TimeRange, nowMs: number) {
  const win = buildTimeRangeWindow(range, nowMs);
  const minDay = getEffectiveMinVisibleDay(site, nowMs);
  const minIso = `${minDay}T00:00:00.000Z`;
  const effectiveStartDay = minDay > win.startDay ? minDay : win.startDay;
  const effectiveFromIso = minIso > win.fromIso ? minIso : win.fromIso;
  return {
    ...win,
    minDay,
    effectiveStartDay,
    effectiveFromIso,
  };
}

export async function getTopPages(
  binding: AnySqliteBinding,
  site: SiteRecord,
  range: TimeRange,
  options: { limit?: number; offset?: number; nowMs?: number } = {},
): Promise<{
  range: TimeRange;
  from: string;
  to: string;
  pages: PageStat[];
  total: number;
  limit: number;
  offset: number;
}> {
  const db = createEdgeSqliteClient(binding);
  const limit = clampLimit(options.limit, 20, 50);
  const offset = clampOffset(options.offset, 10_000);
  const win = resolveEffectiveWindow(site, range, options.nowMs ?? Date.now());

  if (range === "24h") {
    const txResults = await db.transaction([
      {
        sql: `SELECT COUNT(DISTINCT path) AS cnt
              FROM events
              WHERE site_id = ? AND created_at >= ? AND created_at <= ?`,
        params: [site.id, win.effectiveFromIso, win.toIso],
      },
      {
        sql: `SELECT path, COUNT(*) AS pageviews, COUNT(DISTINCT visitor_hash) AS unique_visitors
              FROM events
              WHERE site_id = ? AND created_at >= ? AND created_at <= ?
              GROUP BY path
              ORDER BY pageviews DESC, unique_visitors DESC, path ASC
              LIMIT ? OFFSET ?`,
        params: [site.id, win.effectiveFromIso, win.toIso, limit, offset],
      },
    ]);
    const countRow = txResults[0]?.rows[0] as { cnt?: number } | undefined;
    const rows = (txResults[1]?.rows ?? []) as unknown as {
      path: string;
      pageviews: number;
      unique_visitors: number;
    }[];
    return {
      range,
      from: win.effectiveFromIso,
      to: win.toIso,
      pages: rows.map((r) => ({
        path: r.path,
        pageviews: Number(r.pageviews),
        unique_visitors: Number(r.unique_visitors),
      })),
      total: Number(countRow?.cnt ?? 0),
      limit,
      offset,
    };
  }

  const txResults = await db.transaction([
    {
      sql: `SELECT COUNT(DISTINCT path) AS cnt
            FROM daily_pages
            WHERE site_id = ? AND day >= ? AND day <= ?`,
      params: [site.id, win.effectiveStartDay, win.endDay],
    },
    {
      sql: `SELECT path, SUM(pageviews) AS pageviews, SUM(unique_visitors) AS unique_visitors
            FROM daily_pages
            WHERE site_id = ? AND day >= ? AND day <= ?
            GROUP BY path
            ORDER BY pageviews DESC, unique_visitors DESC, path ASC
            LIMIT ? OFFSET ?`,
      params: [site.id, win.effectiveStartDay, win.endDay, limit, offset],
    },
  ]);

  const countRow = txResults[0]?.rows[0] as { cnt?: number } | undefined;
  const rows = (txResults[1]?.rows ?? []) as unknown as {
    path: string;
    pageviews: number;
    unique_visitors: number;
  }[];

  return {
    range,
    from: win.effectiveFromIso,
    to: win.toIso,
    pages: rows.map((r) => ({
      path: r.path,
      pageviews: Number(r.pageviews),
      unique_visitors: Number(r.unique_visitors),
    })),
    total: Number(countRow?.cnt ?? 0),
    limit,
    offset,
  };
}

export async function getTopReferrers(
  binding: AnySqliteBinding,
  site: SiteRecord,
  range: TimeRange,
  options: { limit?: number; offset?: number; nowMs?: number } = {},
): Promise<{
  range: TimeRange;
  from: string;
  to: string;
  referrers: ReferrerStat[];
  total: number;
  limit: number;
  offset: number;
}> {
  const db = createEdgeSqliteClient(binding);
  const limit = clampLimit(options.limit, 20, 50);
  const offset = clampOffset(options.offset, 10_000);
  const win = resolveEffectiveWindow(site, range, options.nowMs ?? Date.now());

  if (range === "24h") {
    const txResults = await db.transaction([
      {
        sql: `SELECT COUNT(DISTINCT CASE WHEN referrer_host = '' THEN ? ELSE referrer_host END) AS cnt
              FROM events
              WHERE site_id = ? AND created_at >= ? AND created_at <= ?`,
        params: [DIRECT_REFERRER_KEY, site.id, win.effectiveFromIso, win.toIso],
      },
      {
        sql: `SELECT CASE WHEN referrer_host = '' THEN ? ELSE referrer_host END AS referrer,
                     COUNT(*) AS pageviews,
                     COUNT(DISTINCT visitor_hash) AS unique_visitors
              FROM events
              WHERE site_id = ? AND created_at >= ? AND created_at <= ?
              GROUP BY referrer
              ORDER BY pageviews DESC, unique_visitors DESC, referrer ASC
              LIMIT ? OFFSET ?`,
        params: [DIRECT_REFERRER_KEY, site.id, win.effectiveFromIso, win.toIso, limit, offset],
      },
    ]);
    const countRow = txResults[0]?.rows[0] as { cnt?: number } | undefined;
    const rows = (txResults[1]?.rows ?? []) as unknown as {
      referrer: string;
      pageviews: number;
      unique_visitors: number;
    }[];
    return {
      range,
      from: win.effectiveFromIso,
      to: win.toIso,
      referrers: rows.map((r) => ({
        referrer: r.referrer,
        pageviews: Number(r.pageviews),
        unique_visitors: Number(r.unique_visitors),
      })),
      total: Number(countRow?.cnt ?? 0),
      limit,
      offset,
    };
  }

  const txResults = await db.transaction([
    {
      sql: `SELECT COUNT(DISTINCT referrer_host) AS cnt
            FROM daily_referrers
            WHERE site_id = ? AND day >= ? AND day <= ?`,
      params: [site.id, win.effectiveStartDay, win.endDay],
    },
    {
      sql: `SELECT referrer_host AS referrer,
                   SUM(pageviews) AS pageviews,
                   SUM(unique_visitors) AS unique_visitors
            FROM daily_referrers
            WHERE site_id = ? AND day >= ? AND day <= ?
            GROUP BY referrer_host
            ORDER BY pageviews DESC, unique_visitors DESC, referrer ASC
            LIMIT ? OFFSET ?`,
      params: [site.id, win.effectiveStartDay, win.endDay, limit, offset],
    },
  ]);

  const countRow = txResults[0]?.rows[0] as { cnt?: number } | undefined;
  const rows = (txResults[1]?.rows ?? []) as unknown as {
    referrer: string;
    pageviews: number;
    unique_visitors: number;
  }[];

  return {
    range,
    from: win.effectiveFromIso,
    to: win.toIso,
    referrers: rows.map((r) => ({
      referrer: r.referrer,
      pageviews: Number(r.pageviews),
      unique_visitors: Number(r.unique_visitors),
    })),
    total: Number(countRow?.cnt ?? 0),
    limit,
    offset,
  };
}

/**
 * Fetches summary, zero-filled timeseries, top pages, top referrers, and device/OS/browser
 * breakdowns inside ONE snapshot-consistent SQLite transaction (`P2-07`), clamped to the
 * site's effective retention cutoff (`P1-02`/`P2-02`) and exact rolling 24h bounds (`P2-08`).
 */
export async function getSiteStats(
  binding: AnySqliteBinding,
  site: SiteRecord,
  range: TimeRange,
  nowMs = Date.now(),
): Promise<SiteStatsResponse> {
  const db = createEdgeSqliteClient(binding);
  const win = resolveEffectiveWindow(site, range, nowMs);

  const seriesMap = new Map<string, { pageviews: number; unique_visitors: number }>();
  let pageviews = 0;
  let uniqueVisitors = 0;
  let singlePageVisitors = 0;
  let topPages: PageStat[] = [];
  let topReferrers: ReferrerStat[] = [];
  let byDevice: BreakdownStat[] = [];
  let byOs: BreakdownStat[] = [];
  let byBrowser: BreakdownStat[] = [];

  if (range === "24h") {
    const txResults = await db.transaction([
      // 0: Exact rolling 24h hourly timeseries from events (matches summary & export to the exact event)
      {
        sql: `SELECT hour AS bucket, COUNT(*) AS pageviews, COUNT(DISTINCT visitor_hash) AS unique_visitors
              FROM events
              WHERE site_id = ? AND created_at >= ? AND created_at <= ?
              GROUP BY hour
              ORDER BY hour ASC`,
        params: [site.id, win.effectiveFromIso, win.toIso],
      },
      // 1: Summary KPIs
      {
        sql: `SELECT
                COALESCE(SUM(pv), 0) AS pageviews,
                COUNT(*) AS unique_visitors,
                COALESCE(SUM(CASE WHEN pv = 1 THEN 1 ELSE 0 END), 0) AS single_page_visitors
              FROM (
                SELECT visitor_hash, COUNT(*) AS pv
                FROM events
                WHERE site_id = ? AND created_at >= ? AND created_at <= ?
                GROUP BY visitor_hash
              )`,
        params: [site.id, win.effectiveFromIso, win.toIso],
      },
      // 2: Top 20 pages
      {
        sql: `SELECT path, COUNT(*) AS pageviews, COUNT(DISTINCT visitor_hash) AS unique_visitors
              FROM events
              WHERE site_id = ? AND created_at >= ? AND created_at <= ?
              GROUP BY path
              ORDER BY pageviews DESC, unique_visitors DESC, path ASC
              LIMIT 20`,
        params: [site.id, win.effectiveFromIso, win.toIso],
      },
      // 3: Top 20 referrers
      {
        sql: `SELECT CASE WHEN referrer_host = '' THEN ? ELSE referrer_host END AS referrer,
                     COUNT(*) AS pageviews,
                     COUNT(DISTINCT visitor_hash) AS unique_visitors
              FROM events
              WHERE site_id = ? AND created_at >= ? AND created_at <= ?
              GROUP BY referrer
              ORDER BY pageviews DESC, unique_visitors DESC, referrer ASC
              LIMIT 20`,
        params: [DIRECT_REFERRER_KEY, site.id, win.effectiveFromIso, win.toIso],
      },
      // 4: Devices
      {
        sql: `SELECT device_type AS name, COUNT(*) AS pageviews, COUNT(DISTINCT visitor_hash) AS unique_visitors
              FROM events
              WHERE site_id = ? AND created_at >= ? AND created_at <= ?
              GROUP BY device_type
              ORDER BY pageviews DESC, name ASC
              LIMIT 20`,
        params: [site.id, win.effectiveFromIso, win.toIso],
      },
      // 5: OS
      {
        sql: `SELECT os_family AS name, COUNT(*) AS pageviews, COUNT(DISTINCT visitor_hash) AS unique_visitors
              FROM events
              WHERE site_id = ? AND created_at >= ? AND created_at <= ?
              GROUP BY os_family
              ORDER BY pageviews DESC, name ASC
              LIMIT 20`,
        params: [site.id, win.effectiveFromIso, win.toIso],
      },
      // 6: Browsers
      {
        sql: `SELECT browser_family AS name, COUNT(*) AS pageviews, COUNT(DISTINCT visitor_hash) AS unique_visitors
              FROM events
              WHERE site_id = ? AND created_at >= ? AND created_at <= ?
              GROUP BY browser_family
              ORDER BY pageviews DESC, name ASC
              LIMIT 20`,
        params: [site.id, win.effectiveFromIso, win.toIso],
      },
    ]);

    for (const r of (txResults[0]?.rows ?? []) as unknown as {
      bucket: string;
      pageviews: number;
      unique_visitors: number;
    }[]) {
      seriesMap.set(r.bucket, {
        pageviews: Number(r.pageviews),
        unique_visitors: Number(r.unique_visitors),
      });
    }

    const sumRow = txResults[1]?.rows[0] as
      | { pageviews?: number; unique_visitors?: number; single_page_visitors?: number }
      | undefined;
    pageviews = Number(sumRow?.pageviews ?? 0);
    uniqueVisitors = Number(sumRow?.unique_visitors ?? 0);
    singlePageVisitors = Number(sumRow?.single_page_visitors ?? 0);

    topPages = ((txResults[2]?.rows ?? []) as unknown as PageStat[]).map((r) => ({
      path: r.path,
      pageviews: Number(r.pageviews),
      unique_visitors: Number(r.unique_visitors),
    }));
    topReferrers = ((txResults[3]?.rows ?? []) as unknown as ReferrerStat[]).map((r) => ({
      referrer: r.referrer,
      pageviews: Number(r.pageviews),
      unique_visitors: Number(r.unique_visitors),
    }));
    byDevice = ((txResults[4]?.rows ?? []) as unknown as BreakdownStat[]).map((r) => ({
      name: r.name,
      pageviews: Number(r.pageviews),
      unique_visitors: Number(r.unique_visitors),
    }));
    byOs = ((txResults[5]?.rows ?? []) as unknown as BreakdownStat[]).map((r) => ({
      name: r.name,
      pageviews: Number(r.pageviews),
      unique_visitors: Number(r.unique_visitors),
    }));
    byBrowser = ((txResults[6]?.rows ?? []) as unknown as BreakdownStat[]).map((r) => ({
      name: r.name,
      pageviews: Number(r.pageviews),
      unique_visitors: Number(r.unique_visitors),
    }));
  } else {
    const txResults = await db.transaction([
      // 0: Daily pageviews rollup
      {
        sql: `SELECT day AS bucket, SUM(pageviews) AS pageviews
              FROM hourly_stats
              WHERE site_id = ? AND day >= ? AND day <= ?
              GROUP BY day
              ORDER BY day ASC`,
        params: [site.id, win.effectiveStartDay, win.endDay],
      },
      // 1: Exact daily unique visitors rollup
      {
        sql: `SELECT day AS bucket, COUNT(*) AS unique_visitors
              FROM daily_visitors
              WHERE site_id = ? AND day >= ? AND day <= ?
              GROUP BY day
              ORDER BY day ASC`,
        params: [site.id, win.effectiveStartDay, win.endDay],
      },
      // 2: Summary KPIs from daily_visitors
      {
        sql: `SELECT
                COALESCE(SUM(pageviews), 0) AS pageviews,
                COUNT(*) AS unique_visitors,
                COALESCE(SUM(CASE WHEN pageviews = 1 THEN 1 ELSE 0 END), 0) AS single_page_visitors
              FROM daily_visitors
              WHERE site_id = ? AND day >= ? AND day <= ?`,
        params: [site.id, win.effectiveStartDay, win.endDay],
      },
      // 3: Top 20 pages
      {
        sql: `SELECT path, SUM(pageviews) AS pageviews, SUM(unique_visitors) AS unique_visitors
              FROM daily_pages
              WHERE site_id = ? AND day >= ? AND day <= ?
              GROUP BY path
              ORDER BY pageviews DESC, unique_visitors DESC, path ASC
              LIMIT 20`,
        params: [site.id, win.effectiveStartDay, win.endDay],
      },
      // 4: Top 20 referrers
      {
        sql: `SELECT referrer_host AS referrer,
                     SUM(pageviews) AS pageviews,
                     SUM(unique_visitors) AS unique_visitors
              FROM daily_referrers
              WHERE site_id = ? AND day >= ? AND day <= ?
              GROUP BY referrer_host
              ORDER BY pageviews DESC, unique_visitors DESC, referrer ASC
              LIMIT 20`,
        params: [site.id, win.effectiveStartDay, win.endDay],
      },
      // 5: Devices
      {
        sql: `SELECT device_type AS name, SUM(pageviews) AS pageviews, SUM(unique_visitors) AS unique_visitors
              FROM daily_devices
              WHERE site_id = ? AND day >= ? AND day <= ?
              GROUP BY device_type
              ORDER BY pageviews DESC, name ASC
              LIMIT 20`,
        params: [site.id, win.effectiveStartDay, win.endDay],
      },
      // 6: OS
      {
        sql: `SELECT os_family AS name, SUM(pageviews) AS pageviews, SUM(unique_visitors) AS unique_visitors
              FROM daily_devices
              WHERE site_id = ? AND day >= ? AND day <= ?
              GROUP BY os_family
              ORDER BY pageviews DESC, name ASC
              LIMIT 20`,
        params: [site.id, win.effectiveStartDay, win.endDay],
      },
      // 7: Browsers
      {
        sql: `SELECT browser_family AS name, SUM(pageviews) AS pageviews, SUM(unique_visitors) AS unique_visitors
              FROM daily_devices
              WHERE site_id = ? AND day >= ? AND day <= ?
              GROUP BY browser_family
              ORDER BY pageviews DESC, name ASC
              LIMIT 20`,
        params: [site.id, win.effectiveStartDay, win.endDay],
      },
    ]);

    for (const r of (txResults[0]?.rows ?? []) as unknown as {
      bucket: string;
      pageviews: number;
    }[]) {
      seriesMap.set(r.bucket, { pageviews: Number(r.pageviews), unique_visitors: 0 });
    }
    for (const r of (txResults[1]?.rows ?? []) as unknown as {
      bucket: string;
      unique_visitors: number;
    }[]) {
      const existing = seriesMap.get(r.bucket);
      if (existing) existing.unique_visitors = Number(r.unique_visitors);
      else seriesMap.set(r.bucket, { pageviews: 0, unique_visitors: Number(r.unique_visitors) });
    }

    const sumRow = txResults[2]?.rows[0] as
      | { pageviews?: number; unique_visitors?: number; single_page_visitors?: number }
      | undefined;
    pageviews = Number(sumRow?.pageviews ?? 0);
    uniqueVisitors = Number(sumRow?.unique_visitors ?? 0);
    singlePageVisitors = Number(sumRow?.single_page_visitors ?? 0);

    topPages = ((txResults[3]?.rows ?? []) as unknown as PageStat[]).map((r) => ({
      path: r.path,
      pageviews: Number(r.pageviews),
      unique_visitors: Number(r.unique_visitors),
    }));
    topReferrers = ((txResults[4]?.rows ?? []) as unknown as ReferrerStat[]).map((r) => ({
      referrer: r.referrer,
      pageviews: Number(r.pageviews),
      unique_visitors: Number(r.unique_visitors),
    }));
    byDevice = ((txResults[5]?.rows ?? []) as unknown as BreakdownStat[]).map((r) => ({
      name: r.name,
      pageviews: Number(r.pageviews),
      unique_visitors: Number(r.unique_visitors),
    }));
    byOs = ((txResults[6]?.rows ?? []) as unknown as BreakdownStat[]).map((r) => ({
      name: r.name,
      pageviews: Number(r.pageviews),
      unique_visitors: Number(r.unique_visitors),
    }));
    byBrowser = ((txResults[7]?.rows ?? []) as unknown as BreakdownStat[]).map((r) => ({
      name: r.name,
      pageviews: Number(r.pageviews),
      unique_visitors: Number(r.unique_visitors),
    }));
  }

  const timeseries: TimeseriesBucket[] = win.buckets.map((b) => {
    const counts = seriesMap.get(b.bucket);
    return {
      bucket: b.bucket,
      label: b.label,
      pageviews: counts?.pageviews ?? 0,
      unique_visitors: counts?.unique_visitors ?? 0,
    };
  });

  const bounceRate =
    uniqueVisitors > 0 ? Math.round((singlePageVisitors / uniqueVisitors) * 1000) / 10 : 0;
  const avgPages =
    uniqueVisitors > 0 ? Math.round((pageviews / uniqueVisitors) * 100) / 100 : 0;

  return {
    site: {
      id: site.id,
      site_key: site.site_key,
      name: site.name,
      domain: site.domain,
    },
    range,
    from: win.effectiveFromIso,
    to: win.toIso,
    summary: {
      pageviews,
      unique_visitors: uniqueVisitors,
      unique_visitors_scope: "daily_visitor_days",
      bounce_rate: bounceRate,
      avg_pages_per_visitor: avgPages,
      top_page: topPages[0]?.path ?? null,
    },
    timeseries,
    top_pages: topPages,
    top_referrers: topReferrers,
    devices: {
      by_device: byDevice,
      by_os: byOs,
      by_browser: byBrowser,
    },
  };
}

// ---------------------------------------------------------------------------
// O(log N) Row-Value Keyset-Paginated Streaming Export Reader (P1-03 / P2-11)
// ---------------------------------------------------------------------------

export async function countEventsInRange(
  binding: AnySqliteBinding,
  siteId: string,
  fromIso: string,
  toIso: string,
): Promise<number> {
  const db = createEdgeSqliteClient(binding);
  const row = await db.queryFirst<{ cnt: number }>(
    `SELECT COUNT(*) AS cnt
     FROM events
     WHERE site_id = ? AND created_at >= ? AND created_at <= ?`,
    [siteId, fromIso, toIso],
  );
  return Number(row?.cnt ?? 0);
}

/**
 * Fetches one page of events (`limit + 1` lookahead optional) using SQLite row-value
 * composite index comparison `(created_at, id) < (?, ?)` so deep pages stay O(log N).
 */
export async function fetchEventsExportBatch(
  binding: AnySqliteBinding,
  siteId: string,
  options: {
    fromIso: string;
    toIso: string;
    afterCreatedAt?: string;
    afterId?: string;
    limit?: number;
  },
): Promise<RawExportEventRow[]> {
  const db = createEdgeSqliteClient(binding);
  const batchLimit = Math.max(1, Math.min(options.limit ?? EXPORT_BATCH_SIZE, EXPORT_BATCH_SIZE + 1));

  if (options.afterCreatedAt && options.afterId) {
    // Cursor already provides the upper bound (validated <= toIso by caller)
    return db.query<RawExportEventRow>(
      `SELECT id, created_at, path, referrer_host, utm_source, utm_medium, utm_campaign,
              device_type, os_family, browser_family
       FROM events
       WHERE site_id = ?
         AND created_at >= ?
         AND (created_at, id) < (?, ?)
       ORDER BY created_at DESC, id DESC
       LIMIT ?`,
      [
        siteId,
        options.fromIso,
        options.afterCreatedAt,
        options.afterId,
        batchLimit,
      ],
    );
  }

  return db.query<RawExportEventRow>(
    `SELECT id, created_at, path, referrer_host, utm_source, utm_medium, utm_campaign,
            device_type, os_family, browser_family
     FROM events
     WHERE site_id = ? AND created_at >= ? AND created_at <= ?
     ORDER BY created_at DESC, id DESC
     LIMIT ?`,
    [siteId, options.fromIso, options.toIso, batchLimit],
  );
}

// ---------------------------------------------------------------------------
// Coordinated Bounded Retention Cleanup (Atomic Lease + Watermark + Salt Check)
// ---------------------------------------------------------------------------

/**
 * Atomically claims a short-lived cleanup lease for a site so concurrent beacon requests
 * cannot launch duplicate piggyback pruning transactions (`P2-01`).
 */
export async function claimPiggybackPruneLease(
  binding: AnySqliteBinding,
  siteId: string,
  utcDay: string,
  nowMs = Date.now(),
  leaseSeconds = 300,
): Promise<boolean> {
  const db = createEdgeSqliteClient(binding);
  const nowSec = Math.floor(nowMs / 1000);
  const res = await db.execute(
    `UPDATE sites
     SET prune_lease_until = ?
     WHERE id = ? AND last_pruned_day != ? AND prune_lease_until < ?`,
    [nowSec + leaseSeconds, siteId, utcDay, nowSec],
  );
  return res.rowsWritten === 1;
}

/**
 * Advances `min_visible_day` immediately (so reads/exports are 100% consistent even across
 * partial batches — P1-02), physically deletes up to `batchLimit` expired rows from `events`
 * and all 9 rollup tables atomically, and prunes expired `daily_salts` with accurate `has_more`
 * accounting (`P2-03`).
 */
export async function pruneSiteData(
  binding: AnySqliteBinding,
  site: SiteRecord,
  options: { retentionDaysOverride?: number; batchLimit?: number; nowMs?: number } = {},
): Promise<PruneResult> {
  const db = createEdgeSqliteClient(binding);
  const nowMs = options.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const todayDay = formatUtcDay(nowMs);
  const isOverride = options.retentionDaysOverride !== undefined;
  const effectiveRetention = isOverride
    ? normalizeRetentionDays(options.retentionDaysOverride, site.retention_days)
    : site.retention_days;
  const cutoffDay = subtractUtcDays(nowMs, effectiveRetention);
  const batchLimit = Math.max(50, Math.min(options.batchLimit ?? 1000, 5000));

  const txResults = await db.transaction([
    // 0. Advance persistent visibility watermark immediately before partial physical deletion (P1-02)
    {
      sql: `UPDATE sites
            SET min_visible_day = CASE WHEN min_visible_day < ? THEN ? ELSE min_visible_day END
            WHERE id = ?`,
      params: [cutoffDay, cutoffDay, site.id],
    },
    {
      sql: `DELETE FROM events
            WHERE id IN (SELECT id FROM events WHERE site_id = ? AND day < ? LIMIT ?)`,
      params: [site.id, cutoffDay, batchLimit],
    },
    {
      sql: `DELETE FROM hourly_visitors
            WHERE rowid IN (SELECT rowid FROM hourly_visitors WHERE site_id = ? AND day < ? LIMIT ?)`,
      params: [site.id, cutoffDay, batchLimit],
    },
    {
      sql: `DELETE FROM hourly_stats
            WHERE rowid IN (SELECT rowid FROM hourly_stats WHERE site_id = ? AND day < ? LIMIT ?)`,
      params: [site.id, cutoffDay, batchLimit],
    },
    {
      sql: `DELETE FROM daily_visitors
            WHERE rowid IN (SELECT rowid FROM daily_visitors WHERE site_id = ? AND day < ? LIMIT ?)`,
      params: [site.id, cutoffDay, batchLimit],
    },
    {
      sql: `DELETE FROM daily_page_visitors
            WHERE rowid IN (SELECT rowid FROM daily_page_visitors WHERE site_id = ? AND day < ? LIMIT ?)`,
      params: [site.id, cutoffDay, batchLimit],
    },
    {
      sql: `DELETE FROM daily_pages
            WHERE rowid IN (SELECT rowid FROM daily_pages WHERE site_id = ? AND day < ? LIMIT ?)`,
      params: [site.id, cutoffDay, batchLimit],
    },
    {
      sql: `DELETE FROM daily_referrer_visitors
            WHERE rowid IN (SELECT rowid FROM daily_referrer_visitors WHERE site_id = ? AND day < ? LIMIT ?)`,
      params: [site.id, cutoffDay, batchLimit],
    },
    {
      sql: `DELETE FROM daily_referrers
            WHERE rowid IN (SELECT rowid FROM daily_referrers WHERE site_id = ? AND day < ? LIMIT ?)`,
      params: [site.id, cutoffDay, batchLimit],
    },
    {
      sql: `DELETE FROM daily_device_visitors
            WHERE rowid IN (SELECT rowid FROM daily_device_visitors WHERE site_id = ? AND day < ? LIMIT ?)`,
      params: [site.id, cutoffDay, batchLimit],
    },
    {
      sql: `DELETE FROM daily_devices
            WHERE rowid IN (SELECT rowid FROM daily_devices WHERE site_id = ? AND day < ? LIMIT ?)`,
      params: [site.id, cutoffDay, batchLimit],
    },
  ]);

  const deletedEvents = Number(txResults[1]?.rowsWritten ?? 0);
  let deletedRollups = 0;
  for (let i = 2; i < txResults.length; i++) {
    deletedRollups += Number(txResults[i]?.rowsWritten ?? 0);
  }

  // Check remaining expired site rows across all 10 site tables
  const remRow = await db.queryFirst<{ rem: number }>(
    `SELECT (
       EXISTS(SELECT 1 FROM events WHERE site_id = ? AND day < ?)
       OR EXISTS(SELECT 1 FROM hourly_visitors WHERE site_id = ? AND day < ?)
       OR EXISTS(SELECT 1 FROM hourly_stats WHERE site_id = ? AND day < ?)
       OR EXISTS(SELECT 1 FROM daily_visitors WHERE site_id = ? AND day < ?)
       OR EXISTS(SELECT 1 FROM daily_page_visitors WHERE site_id = ? AND day < ?)
       OR EXISTS(SELECT 1 FROM daily_pages WHERE site_id = ? AND day < ?)
       OR EXISTS(SELECT 1 FROM daily_referrer_visitors WHERE site_id = ? AND day < ?)
       OR EXISTS(SELECT 1 FROM daily_referrers WHERE site_id = ? AND day < ?)
       OR EXISTS(SELECT 1 FROM daily_device_visitors WHERE site_id = ? AND day < ?)
       OR EXISTS(SELECT 1 FROM daily_devices WHERE site_id = ? AND day < ?)
     ) AS rem`,
    [
      site.id,
      cutoffDay,
      site.id,
      cutoffDay,
      site.id,
      cutoffDay,
      site.id,
      cutoffDay,
      site.id,
      cutoffDay,
      site.id,
      cutoffDay,
      site.id,
      cutoffDay,
      site.id,
      cutoffDay,
      site.id,
      cutoffDay,
      site.id,
      cutoffDay,
    ],
  );
  const hasMoreSiteRows = Number(remRow?.rem ?? 0) === 1;

  // Global salt maintenance: prune salts strictly older than the global max retention window
  // (always preserving today's UTC day salt) and report remaining expired salts accurately (P2-03)
  const maxRetRow = await db.queryFirst<{ max_ret: number }>(
    "SELECT COALESCE(MAX(retention_days), 90) AS max_ret FROM sites",
  );
  const globalMaxRetention = Number(maxRetRow?.max_ret ?? site.retention_days);
  const saltCutoffDay = subtractUtcDays(nowMs, globalMaxRetention);

  const saltTx = await db.transaction([
    {
      sql: `DELETE FROM daily_salts
            WHERE day IN (
              SELECT day FROM daily_salts WHERE day < ? AND day < ? LIMIT 500
            )`,
      params: [saltCutoffDay, todayDay],
    },
    {
      sql: "SELECT EXISTS(SELECT 1 FROM daily_salts WHERE day < ? AND day < ?) AS rem_salts",
      params: [saltCutoffDay, todayDay],
    },
  ]);
  const deletedSalts = Number(saltTx[0]?.rowsWritten ?? 0);
  const hasMoreSalts = Number((saltTx[1]?.rows[0] as { rem_salts?: number } | undefined)?.rem_salts ?? 0) === 1;
  const hasMore = hasMoreSiteRows || hasMoreSalts;

  // Only advance routine `last_pruned_day` when routine retention (or tighter) finished completely
  const coversRoutineRetention = !isOverride || effectiveRetention <= site.retention_days;
  if (!hasMore && coversRoutineRetention) {
    await db.execute(
      "UPDATE sites SET last_pruned_day = ?, prune_lease_until = 0 WHERE id = ?",
      [todayDay, site.id],
    );
  } else if (hasMore) {
    // Bounded 60s retry backoff on large backlogs so incoming hits don't spin aggressively
    await db.execute(
      "UPDATE sites SET prune_lease_until = ? WHERE id = ?",
      [nowSec + 60, site.id],
    );
  }

  return {
    cutoff_day: cutoffDay,
    deleted_events: deletedEvents,
    deleted_rollups: deletedRollups,
    deleted_salts: deletedSalts,
    has_more_site_rows: hasMoreSiteRows,
    has_more_salts: hasMoreSalts,
    has_more: hasMore,
  };
}
