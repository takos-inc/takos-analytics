/**
 * Takos Analytics — Pure DOM (zero innerHTML) calm monochrome owner dashboard.
 * Renders KPI cards, native inline SVG time-series chart, top pages/referrers,
 * device/OS/browser breakdowns, site settings & embed snippet, CSV/JSON export, and pruning.
 */

import {
  buildEmbedSnippet,
  VALID_TIME_RANGES,
  type TimeRange,
} from "../shared/analytics";

interface SiteRecord {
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
  revision: number;
  pageviews_30d?: number;
  visitors_30d?: number;
  created_at: string;
  updated_at: string;
}

interface PageStat {
  path: string;
  pageviews: number;
  unique_visitors: number;
}

interface ReferrerStat {
  referrer: string;
  pageviews: number;
  unique_visitors: number;
}

interface BreakdownStat {
  name: string;
  pageviews: number;
  unique_visitors: number;
}

interface TimeseriesBucket {
  bucket: string;
  label: string;
  pageviews: number;
  unique_visitors: number;
}

interface SiteStats {
  site: { id: string; site_key: string; name: string; domain: string };
  range: TimeRange;
  from: string;
  to: string;
  summary: {
    pageviews: number;
    unique_visitors: number;
    unique_visitors_scope: "daily_visitor_days";
    bounce_rate: number;
    avg_pages_per_visitor: number;
    top_page: string | null;
  };
  timeseries: TimeseriesBucket[];
  top_pages: PageStat[];
  top_referrers: ReferrerStat[];
  devices: {
    by_device: BreakdownStat[];
    by_os: BreakdownStat[];
    by_browser: BreakdownStat[];
  };
}

interface AuthStatus {
  authenticated: boolean;
  authMode: "oidc" | "token" | "open" | "locked";
  loginUrl: string | null;
}

const SVG_NS = "http://www.w3.org/2000/svg";
const SITES_PAGE_SIZE = 50;

let statsLoadSeq = 0;
let statsController: AbortController | null = null;
let sitesLoadSeq = 0;
let mutationOpSeq = 0;

function readInitialTheme(): "light" | "dark" {
  try {
    return localStorage.getItem("takos-analytics-theme") === "dark" ? "dark" : "light";
  } catch {
    return "light";
  }
}

const state = {
  auth: null as AuthStatus | null,
  origin: window.location.origin,
  sites: [] as SiteRecord[],
  sitesTotal: 0,
  loadingMoreSites: false,
  selectedSiteId: null as string | null,
  selectedSite: null as SiteRecord | null,
  draftSite: null as SiteRecord | null,
  draftOriginsText: "",
  draftDirty: false,
  activeTab: "overview" as "overview" | "settings",
  range: "7d" as TimeRange,
  stats: null as SiteStats | null,
  loadingStats: false,
  creatingSite: false,
  newSiteName: "",
  newSiteDomain: "",
  confirmDeleteSiteId: null as string | null,
  message: "",
  error: "",
  copiedSnippet: false,
  theme: readInitialTheme(),
};

function applyTheme(): void {
  document.documentElement.setAttribute("data-theme", state.theme);
  try {
    localStorage.setItem("takos-analytics-theme", state.theme);
  } catch {
    // Ignore storage unavailability
  }
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string>,
  ...children: (Node | string | null | undefined)[]
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") node.className = v;
      else node.setAttribute(k, v);
    }
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    node.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function svgEl<K extends keyof SVGElementTagNameMap>(
  tag: K,
  attrs?: Record<string, string>,
  ...children: (Node | string | null | undefined)[]
): SVGElementTagNameMap[K] {
  const node = document.createElementNS(SVG_NS, tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, v);
    }
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    node.append(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function fmtNum(n: number): string {
  return n.toLocaleString("en-US");
}

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: {
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers ?? {}),
    },
  });
  const data = (await res.json()) as T & { error?: string };
  if (!res.ok) {
    throw new Error(data.error ?? `Request failed (${res.status})`);
  }
  return data;
}

function syncDraftFromSite(site: SiteRecord): void {
  state.selectedSite = structuredClone(site);
  state.draftSite = structuredClone(site);
  state.draftOriginsText = site.allowed_origins.join("\n");
  state.draftDirty = false;
}

async function loadSites(): Promise<void> {
  const seq = ++sitesLoadSeq;
  const loadedCount = Math.max(SITES_PAGE_SIZE, state.sites.length);
  const res = await api<{ sites: SiteRecord[]; total: number; origin?: string }>(
    `/api/sites?limit=${Math.min(loadedCount, SITES_PAGE_SIZE)}&offset=0`,
  );
  if (seq !== sitesLoadSeq) return;

  // Preserve extra paginated items already loaded when refreshing page 0 (P2-12)
  const freshIds = new Set(res.sites.map((s) => s.id));
  const preservedTail = state.sites.filter((s) => !freshIds.has(s.id));
  state.sites = [...res.sites, ...preservedTail];
  state.sitesTotal = res.total;
  if (res.origin) state.origin = res.origin;

  if (!state.selectedSiteId && state.sites.length > 0) {
    selectSite(state.sites[0]!);
  } else if (state.selectedSiteId) {
    const found = state.sites.find((s) => s.id === state.selectedSiteId);
    if (found) {
      state.selectedSite = structuredClone(found);
      // Never clobber unsaved user edits during background refreshes (P2-12)
      if (!state.draftDirty) {
        syncDraftFromSite(found);
      }
    } else if (!state.selectedSite) {
      // Selected site was removed; fall back cleanly
      if (state.sites.length > 0) {
        selectSite(state.sites[0]!);
      } else {
        state.selectedSiteId = null;
        state.draftSite = null;
        state.stats = null;
      }
    }
  }
  render();
}

async function loadMoreSites(): Promise<void> {
  if (state.loadingMoreSites || state.sites.length >= state.sitesTotal) return;
  const seq = sitesLoadSeq;
  state.loadingMoreSites = true;
  render();
  try {
    const res = await api<{ sites: SiteRecord[]; total: number }>(
      `/api/sites?limit=${SITES_PAGE_SIZE}&offset=${state.sites.length}`,
    );
    if (seq !== sitesLoadSeq) return;
    const seen = new Set(state.sites.map((s) => s.id));
    for (const s of res.sites) {
      if (!seen.has(s.id)) state.sites.push(s);
    }
    state.sitesTotal = res.total;
  } finally {
    if (seq === sitesLoadSeq) {
      state.loadingMoreSites = false;
      render();
    }
  }
}

function selectSite(site: SiteRecord): void {
  const changed = state.selectedSiteId !== site.id;
  state.selectedSiteId = site.id;
  syncDraftFromSite(site);
  state.confirmDeleteSiteId = null;
  state.copiedSnippet = false;
  if (changed) {
    state.message = "";
    state.error = "";
    state.stats = null;
  }
  void loadStats();
}

async function loadStats(): Promise<void> {
  const siteId = state.selectedSiteId;
  const targetRange = state.range;
  if (!siteId) return;
  statsController?.abort();
  const ctrl = new AbortController();
  statsController = ctrl;
  const seq = ++statsLoadSeq;
  // Clear stale stats if switching ranges so a fetch error never shows the wrong range (P2-12)
  if (state.stats && (state.stats.site.id !== siteId || state.stats.range !== targetRange)) {
    state.stats = null;
  }
  state.loadingStats = true;
  render();

  try {
    const res = await api<SiteStats>(
      `/api/sites/${encodeURIComponent(siteId)}/stats?range=${encodeURIComponent(targetRange)}`,
      { signal: ctrl.signal },
    );
    if (seq !== statsLoadSeq || state.selectedSiteId !== siteId || state.range !== targetRange) {
      return;
    }
    state.stats = res;
    state.error = "";
  } catch (err) {
    if (ctrl.signal.aborted || seq !== statsLoadSeq) return;
    state.stats = null;
    state.error = err instanceof Error ? err.message : "Failed to load analytics";
  } finally {
    if (seq === statsLoadSeq) {
      state.loadingStats = false;
      render();
    }
  }
}

// ---------------------------------------------------------------------------
// Native Inline SVG Chart (Deduplicated Integer Ticks, Flat Monochrome — P3-05)
// ---------------------------------------------------------------------------

function buildIntegerTicks(maxVal: number): number[] {
  if (maxVal <= 4) {
    const out: number[] = [];
    for (let i = 0; i <= maxVal; i++) out.push(i);
    return out;
  }
  const step = Math.ceil(maxVal / 4);
  const out = new Set<number>([0]);
  for (let i = 1; i <= 4; i++) {
    out.add(Math.min(maxVal, i * step));
  }
  out.add(maxVal);
  return [...out].sort((a, b) => a - b);
}

function renderTimeseriesChart(buckets: TimeseriesBucket[]): HTMLElement {
  const width = 880;
  const height = 220;
  const padL = 48;
  const padR = 14;
  const padT = 16;
  const padB = 30;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const maxVal = Math.max(
    1,
    ...buckets.map((b) => Math.max(b.pageviews, b.unique_visitors)),
  );
  const ticks = buildIntegerTicks(maxVal);

  const svg = svgEl("svg", {
    class: "chart-svg",
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
    "aria-label": "Pageviews and daily unique visitors over time",
  });

  for (const val of ticks) {
    const ratio = val / maxVal;
    const y = padT + plotH - ratio * plotH;
    svg.append(
      svgEl("line", {
        x1: String(padL),
        y1: y.toFixed(1),
        x2: String(width - padR),
        y2: y.toFixed(1),
        stroke: "var(--border)",
        "stroke-width": "1",
      }),
    );
    svg.append(
      svgEl(
        "text",
        {
          x: String(padL - 8),
          y: (y + 4).toFixed(1),
          "text-anchor": "end",
          fill: "var(--text-muted)",
          "font-size": "10.5",
          "font-family": "var(--font-mono)",
        },
        fmtNum(val),
      ),
    );
  }

  const count = Math.max(1, buckets.length);
  const slotW = plotW / count;
  const barGap = count > 45 ? 1.5 : 3;
  const barW = Math.max(2, slotW - barGap);
  const uvPoints: string[] = [];

  const labelStep = count <= 10 ? 1 : count <= 26 ? 4 : count <= 35 ? 5 : 15;

  buckets.forEach((b, idx) => {
    const x = padL + idx * slotW + barGap / 2;
    const pvH = b.pageviews > 0 ? Math.max(2, (b.pageviews / maxVal) * plotH) : 0;
    const uvH = b.unique_visitors > 0 ? Math.max(2, (b.unique_visitors / maxVal) * plotH) : 0;

    const g = svgEl("g");
    g.append(
      svgEl(
        "title",
        undefined,
        `${b.bucket} — ${fmtNum(b.pageviews)} pageviews, ${fmtNum(b.unique_visitors)} daily unique visitors`,
      ),
    );

    if (pvH > 0) {
      g.append(
        svgEl("rect", {
          x: x.toFixed(1),
          y: (padT + plotH - pvH).toFixed(1),
          width: barW.toFixed(1),
          height: pvH.toFixed(1),
          rx: count > 45 ? "1" : "2",
          fill: "var(--bar-primary)",
          opacity: "0.85",
        }),
      );
    }

    if (uvH > 0) {
      const innerW = Math.max(1.5, barW * 0.55);
      const innerX = x + (barW - innerW) / 2;
      g.append(
        svgEl("rect", {
          x: innerX.toFixed(1),
          y: (padT + plotH - uvH).toFixed(1),
          width: innerW.toFixed(1),
          height: uvH.toFixed(1),
          rx: "1",
          fill: "var(--bar-secondary)",
        }),
      );
    }

    const cx = x + barW / 2;
    const cy = padT + plotH - (b.unique_visitors / maxVal) * plotH;
    uvPoints.push(`${cx.toFixed(1)},${cy.toFixed(1)}`);

    if (idx % labelStep === 0 || idx === buckets.length - 1) {
      svg.append(
        svgEl(
          "text",
          {
            x: cx.toFixed(1),
            y: String(height - 8),
            "text-anchor": "middle",
            fill: "var(--text-muted)",
            "font-size": "10",
            "font-family": "var(--font-mono)",
          },
          b.label,
        ),
      );
    }

    svg.append(g);
  });

  if (uvPoints.length > 1) {
    svg.append(
      svgEl("polyline", {
        points: uvPoints.join(" "),
        fill: "none",
        stroke: "var(--bar-secondary)",
        "stroke-width": "1.6",
        "stroke-linejoin": "round",
        "stroke-linecap": "round",
      }),
    );
  }

  return el("div", { class: "chart-wrap" }, svg);
}

// ---------------------------------------------------------------------------
// Tables & Breakdown Cards
// ---------------------------------------------------------------------------

function renderMetricTable(
  title: string,
  colHeader: string,
  rows: { label: string; pageviews: number; unique_visitors: number; mono?: boolean }[],
): HTMLElement {
  const card = el("section", { class: "card" }, el("h2", { class: "card-title" }, title));
  if (rows.length === 0) {
    card.append(el("div", { class: "status-line" }, "No data recorded in this period."));
    return card;
  }

  const maxPv = Math.max(1, ...rows.map((r) => r.pageviews));
  const table = el("table", { class: "data-table" });
  table.append(
    el(
      "thead",
      undefined,
      el(
        "tr",
        undefined,
        el("th", undefined, colHeader),
        el("th", { class: "num-col" }, "Views"),
        el("th", { class: "num-col" }, "Visitor-days"),
      ),
    ),
  );

  const tbody = el("tbody");
  for (const r of rows) {
    const pct = Math.max(2, Math.round((r.pageviews / maxPv) * 100));
    const fill = el("div", { class: "bar-fill" });
    fill.style.width = `${pct}%`;
    const labelNode = el(
      "div",
      { class: `bar-label${r.mono ? " mono" : ""}`, title: r.label },
      r.label,
    );
    tbody.append(
      el(
        "tr",
        undefined,
        el(
          "td",
          { class: "label-cell" },
          el("div", { class: "bar-row" }, labelNode, el("div", { class: "bar-track" }, fill)),
        ),
        el("td", { class: "num-col" }, fmtNum(r.pageviews)),
        el("td", { class: "num-col" }, fmtNum(r.unique_visitors)),
      ),
    );
  }
  table.append(tbody);
  card.append(table);
  return card;
}

// ---------------------------------------------------------------------------
// Overview Tab
// ---------------------------------------------------------------------------

function renderOverview(site: SiteRecord): HTMLElement {
  const wrap = el("div", { class: "workspace-body" });

  const rangeTabs = el("div", { class: "tabs" });
  for (const r of VALID_TIME_RANGES) {
    const btn = el(
      "button",
      { class: `tab-btn${state.range === r ? " active" : ""}`, type: "button" },
      r,
    );
    btn.addEventListener("click", () => {
      if (state.range === r) return;
      state.range = r;
      void loadStats();
    });
    rangeTabs.append(btn);
  }

  const refreshBtn = el("button", { class: "btn btn-sm", type: "button" }, "Refresh");
  refreshBtn.disabled = state.loadingStats;
  refreshBtn.addEventListener("click", () => {
    void loadStats();
    void loadSites();
  });

  const csvLink = el(
    "a",
    {
      class: "btn btn-sm",
      href: `/api/sites/${encodeURIComponent(site.id)}/export?range=${encodeURIComponent(state.range)}&format=csv`,
    },
    "Export CSV",
  );
  const jsonLink = el(
    "a",
    {
      class: "btn btn-sm",
      href: `/api/sites/${encodeURIComponent(site.id)}/export?range=${encodeURIComponent(state.range)}&format=json`,
    },
    "Export JSON",
  );

  wrap.append(
    el(
      "div",
      { class: "card-header" },
      el("div", { class: "row-gap" }, rangeTabs, refreshBtn),
      el("div", { class: "row-gap" }, csvLink, jsonLink),
    ),
  );

  if (state.error) {
    wrap.append(el("div", { class: "text-danger" }, state.error));
  }

  if (state.loadingStats && !state.stats) {
    wrap.append(el("div", { class: "empty-state" }, "Loading analytics..."));
    return wrap;
  }

  const stats = state.stats;
  if (!stats) {
    wrap.append(el("div", { class: "empty-state" }, "No statistics loaded for this range."));
    return wrap;
  }

  const visitorSubtitle =
    stats.range === "24h"
      ? "Rolling 24h daily-salted estimates"
      : "Sum of UTC daily unique visitors (visitor-days)";

  wrap.append(
    el(
      "div",
      { class: "kpi-grid" },
      el(
        "div",
        { class: "kpi-card" },
        el("div", { class: "kpi-label" }, "Pageviews"),
        el("div", { class: "kpi-value" }, fmtNum(stats.summary.pageviews)),
        el("div", { class: "kpi-sub" }, stats.range === "24h" ? "Rolling 24 hours" : `UTC window: ${stats.range}`),
      ),
      el(
        "div",
        { class: "kpi-card" },
        el("div", { class: "kpi-label" }, "Daily Unique Visitors"),
        el("div", { class: "kpi-value" }, fmtNum(stats.summary.unique_visitors)),
        el("div", { class: "kpi-sub" }, visitorSubtitle),
      ),
      el(
        "div",
        { class: "kpi-card" },
        el("div", { class: "kpi-label" }, "Top Page"),
        el(
          "div",
          { class: "kpi-value kpi-value-path", title: stats.summary.top_page ?? "—" },
          stats.summary.top_page ?? "—",
        ),
        el(
          "div",
          { class: "kpi-sub" },
          stats.top_pages[0] ? `${fmtNum(stats.top_pages[0].pageviews)} views` : "No hits yet",
        ),
      ),
      el(
        "div",
        { class: "kpi-card" },
        el("div", { class: "kpi-label" }, "Bounce / Avg Pages"),
        el("div", { class: "kpi-value" }, `${stats.summary.bounce_rate.toFixed(1)}%`),
        el("div", { class: "kpi-sub" }, `${stats.summary.avg_pages_per_visitor.toFixed(2)} pages / visitor-day`),
      ),
    ),
  );

  wrap.append(
    el(
      "section",
      { class: "card" },
      el(
        "div",
        { class: "card-header" },
        el("h2", { class: "card-title" }, "Traffic Trend (UTC)"),
        el(
          "div",
          { class: "legend" },
          el("span", { class: "legend-item" }, el("span", { class: "legend-swatch legend-swatch-pv" }), "Pageviews"),
          el("span", { class: "legend-item" }, el("span", { class: "legend-swatch legend-swatch-uv" }), "Daily Unique Visitors"),
        ),
      ),
      renderTimeseriesChart(stats.timeseries),
    ),
  );

  wrap.append(
    el(
      "div",
      { class: "grid-2" },
      renderMetricTable(
        "Top Pages",
        "Path",
        stats.top_pages.map((p) => ({
          label: p.path,
          pageviews: p.pageviews,
          unique_visitors: p.unique_visitors,
          mono: true,
        })),
      ),
      renderMetricTable(
        "Top Referrers",
        "Source Host",
        stats.top_referrers.map((r) => ({
          label: r.referrer,
          pageviews: r.pageviews,
          unique_visitors: r.unique_visitors,
          mono: r.referrer !== "(direct)",
        })),
      ),
    ),
  );

  wrap.append(
    el(
      "div",
      { class: "grid-3" },
      renderMetricTable(
        "Devices",
        "Type",
        stats.devices.by_device.map((d) => ({
          label: d.name,
          pageviews: d.pageviews,
          unique_visitors: d.unique_visitors,
        })),
      ),
      renderMetricTable(
        "Operating Systems",
        "OS",
        stats.devices.by_os.map((d) => ({
          label: d.name,
          pageviews: d.pageviews,
          unique_visitors: d.unique_visitors,
        })),
      ),
      renderMetricTable(
        "Browsers",
        "Browser",
        stats.devices.by_browser.map((d) => ({
          label: d.name,
          pageviews: d.pageviews,
          unique_visitors: d.unique_visitors,
        })),
      ),
    ),
  );

  wrap.append(
    el(
      "div",
      { class: "status-line" },
      "Privacy-first telemetry: cookie-less tracker (credentials omitted), zero localStorage tracking, zero raw IPs stored, daily rotating WebCrypto salts (pseudonymous daily visitor-day estimates), and client + server URL query stripping (UTM only).",
    ),
  );

  return wrap;
}

// ---------------------------------------------------------------------------
// Settings & Embed Tab
// ---------------------------------------------------------------------------

function renderSettings(draft: SiteRecord): HTMLElement {
  const wrap = el("div", { class: "workspace-body" });
  const persisted = state.selectedSite ?? draft;
  const snippet = buildEmbedSnippet(state.origin, persisted.site_key);

  const copyBtn = el(
    "button",
    { class: "btn btn-sm", type: "button" },
    state.copiedSnippet ? "Copied" : "Copy snippet",
  );
  copyBtn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(snippet);
      state.copiedSnippet = true;
      render();
      window.setTimeout(() => {
        state.copiedSnippet = false;
        render();
      }, 2000);
    } catch {
      state.message = "Select and copy the embed snippet manually.";
      render();
    }
  });

  wrap.append(
    el(
      "section",
      { class: "card" },
      el("div", { class: "card-header" }, el("h2", { class: "card-title" }, "Embed Tracker (< 2 KB, Cookie-less)"), copyBtn),
      el(
        "div",
        { class: "status-line" },
        "Paste inside your site's <head> tag. Strips query strings/fragments in the browser before transmission, omits cookies, defers prerendered pages, and tracks SPA pushState/popstate navigation.",
      ),
      el("div", { class: "snippet-box" }, snippet),
    ),
  );

  const markDirty = () => {
    state.draftDirty = true;
  };

  const nameIn = el("input", { class: "input", value: draft.name, maxlength: "160" });
  nameIn.addEventListener("input", () => {
    draft.name = nameIn.value;
    markDirty();
  });

  const keyIn = el("input", { class: "input mono", value: draft.site_key, maxlength: "64" });
  keyIn.addEventListener("input", () => {
    draft.site_key = keyIn.value;
    markDirty();
  });

  const domainIn = el("input", {
    class: "input mono",
    value: draft.domain,
    placeholder: "example.com",
    maxlength: "253",
  });
  domainIn.addEventListener("input", () => {
    draft.domain = domainIn.value;
    markDirty();
  });

  const originsIn = el("textarea", {
    class: "textarea mono",
    rows: "3",
    placeholder: "https://example.com\nhttps://www.example.com\n(Leave empty to accept hits from any origin)",
  });
  originsIn.value = state.draftOriginsText;
  originsIn.addEventListener("input", () => {
    state.draftOriginsText = originsIn.value;
    markDirty();
  });

  const retentionIn = el("input", {
    class: "input",
    type: "number",
    min: "7",
    max: "3650",
    value: String(draft.retention_days),
  });
  retentionIn.addEventListener("input", () => {
    const n = Number(retentionIn.value);
    if (Number.isInteger(n)) draft.retention_days = n;
    markDirty();
  });

  const rateIn = el("input", {
    class: "input",
    type: "number",
    min: "10",
    max: "5000",
    value: String(draft.rate_limit_per_minute),
  });
  rateIn.addEventListener("input", () => {
    const n = Number(rateIn.value);
    if (Number.isInteger(n)) draft.rate_limit_per_minute = n;
    markDirty();
  });

  const gpcCb = el("input", { type: "checkbox" });
  gpcCb.checked = draft.respect_gpc;
  gpcCb.addEventListener("change", () => {
    draft.respect_gpc = gpcCb.checked;
    markDirty();
  });

  const dntCb = el("input", { type: "checkbox" });
  dntCb.checked = draft.respect_dnt;
  dntCb.addEventListener("change", () => {
    draft.respect_dnt = dntCb.checked;
    markDirty();
  });

  const activeCb = el("input", { type: "checkbox" });
  activeCb.checked = draft.is_active;
  activeCb.addEventListener("change", () => {
    draft.is_active = activeCb.checked;
    markDirty();
  });

  const saveBtn = el("button", { class: "btn btn-primary", type: "button" }, "Save settings");
  saveBtn.addEventListener("click", async () => {
    const targetSiteId = draft.id;
    const opSeq = ++mutationOpSeq;
    state.error = "";
    state.message = "";
    const parsedOrigins = state.draftOriginsText
      .split(/[\r\n,]+/u)
      .map((s) => s.trim())
      .filter(Boolean);
    try {
      const res = await api<{ site: SiteRecord }>(`/api/sites/${encodeURIComponent(targetSiteId)}`, {
        method: "PATCH",
        body: JSON.stringify({
          name: draft.name,
          site_key: draft.site_key,
          domain: draft.domain,
          allowed_origins: parsedOrigins,
          respect_gpc: draft.respect_gpc,
          respect_dnt: draft.respect_dnt,
          retention_days: draft.retention_days,
          rate_limit_per_minute: draft.rate_limit_per_minute,
          is_active: draft.is_active,
          expected_revision: draft.revision,
        }),
      });
      // Ignore stale completion if user switched to another site (P2-12)
      if (state.selectedSiteId === targetSiteId && opSeq === mutationOpSeq) {
        syncDraftFromSite(res.site);
        state.message = "Site settings saved.";
      }
      await loadSites();
    } catch (err) {
      if (state.selectedSiteId === targetSiteId && opSeq === mutationOpSeq) {
        state.error = err instanceof Error ? err.message : "Failed to save settings";
        render();
      }
    }
  });

  wrap.append(
    el(
      "section",
      { class: "card" },
      el("h2", { class: "card-title" }, "Site Configuration"),
      el(
        "div",
        { class: "grid-2" },
        el("label", { class: "field-label" }, "Site name", nameIn),
        el("label", { class: "field-label" }, "Site key (data-site)", keyIn),
      ),
      el("label", { class: "field-label" }, "Primary domain (for self-referrer filtering)", domainIn),
      el("label", { class: "field-label" }, "Allowed origins (strict origin allowlist, one per line)", originsIn),
      el(
        "div",
        { class: "grid-2" },
        el("label", { class: "field-label" }, "Retention window (7–3650 days)", retentionIn),
        el("label", { class: "field-label" }, "Rate limit (10–5000 hits / IP / min)", rateIn),
      ),
      el("label", { class: "checkbox-row" }, gpcCb, "Respect Sec-GPC: 1 (Global Privacy Control)"),
      el("label", { class: "checkbox-row" }, dntCb, "Respect DNT: 1 (Do Not Track)"),
      el("label", { class: "checkbox-row" }, activeCb, "Collection active"),
      el("div", { class: "row-gap" }, saveBtn),
    ),
  );

  const pruneBtn = el("button", { class: "btn", type: "button" }, "Prune old events");
  pruneBtn.addEventListener("click", async () => {
    const targetSiteId = draft.id;
    const opSeq = ++mutationOpSeq;
    state.error = "";
    state.message = "";
    try {
      const res = await api<{
        cutoff_day: string;
        deleted_events: number;
        deleted_rollups: number;
        deleted_salts: number;
        has_more: boolean;
      }>(`/api/sites/${encodeURIComponent(targetSiteId)}/prune`, { method: "POST" });
      if (state.selectedSiteId === targetSiteId && opSeq === mutationOpSeq) {
        state.message = `Pruned data older than ${res.cutoff_day}: ${res.deleted_events} events, ${res.deleted_rollups} rollup rows, ${res.deleted_salts} expired salts${res.has_more ? " (more rows remain — click again)" : ""}.`;
        await loadStats();
      }
      await loadSites();
    } catch (err) {
      if (state.selectedSiteId === targetSiteId && opSeq === mutationOpSeq) {
        state.error = err instanceof Error ? err.message : "Prune failed";
        render();
      }
    }
  });

  const confirmingThisSite = state.confirmDeleteSiteId === draft.id;
  const delBtn = el(
    "button",
    { class: "btn btn-danger", type: "button" },
    confirmingThisSite ? "Confirm permanent delete" : "Delete site",
  );
  delBtn.addEventListener("click", async () => {
    const targetSiteId = draft.id;
    if (state.confirmDeleteSiteId !== targetSiteId) {
      state.confirmDeleteSiteId = targetSiteId;
      render();
      return;
    }
    const opSeq = ++mutationOpSeq;
    state.error = "";
    state.message = "";
    try {
      await api(`/api/sites/${encodeURIComponent(targetSiteId)}`, { method: "DELETE" });
      state.sites = state.sites.filter((s) => s.id !== targetSiteId);
      if (state.selectedSiteId === targetSiteId) {
        state.selectedSiteId = null;
        state.selectedSite = null;
        state.draftSite = null;
        state.draftDirty = false;
        state.stats = null;
      }
      if (state.confirmDeleteSiteId === targetSiteId) {
        state.confirmDeleteSiteId = null;
      }
      await loadSites();
    } catch (err) {
      if (state.selectedSiteId === targetSiteId && opSeq === mutationOpSeq) {
        state.error = err instanceof Error ? err.message : "Delete failed";
        render();
      }
    }
  });

  wrap.append(
    el(
      "section",
      { class: "card" },
      el("h2", { class: "card-title" }, "Data Retention & Maintenance"),
      el(
        "div",
        { class: "status-line" },
        `Expired records older than ${persisted.retention_days} days are excluded immediately from stats and exports. Physical deletion runs via coordinated piggyback pruning once per UTC day (zero cron triggers, $0 idle cost) or on demand here.`,
      ),
      el("div", { class: "row-gap" }, pruneBtn, delBtn),
    ),
  );

  if (state.message) wrap.append(el("div", { class: "text-ok" }, state.message));
  if (state.error) wrap.append(el("div", { class: "text-danger" }, state.error));

  return wrap;
}

// ---------------------------------------------------------------------------
// Auth Gate & Shell
// ---------------------------------------------------------------------------

function renderAuthGate(root: HTMLElement): void {
  const auth = state.auth!;
  const box = el("div", { class: "auth-gate" });
  box.append(
    el(
      "div",
      { class: "brand-id" },
      el("img", { src: "/icon.svg", alt: "Takos Analytics" }),
      "Takos Analytics",
    ),
  );

  if (auth.authMode === "oidc" && auth.loginUrl) {
    box.append(
      el("p", { class: "status-line" }, "Sign in with your Takosumi workspace account to inspect analytics."),
      el("a", { class: "btn btn-primary", href: auth.loginUrl }, "Sign in"),
    );
  } else if (auth.authMode === "token") {
    const tokenInput = el("input", { class: "input", type: "password", placeholder: "Access token" });
    const errEl = el("div", { class: "text-danger" });
    const form = el(
      "form",
      { class: "auth-form" },
      tokenInput,
      errEl,
      el("button", { class: "btn btn-primary", type: "submit" }, "Unlock"),
    );
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/auth/token-login", {
          method: "POST",
          body: JSON.stringify({ token: tokenInput.value }),
        });
        await bootstrap();
      } catch (err) {
        errEl.textContent = err instanceof Error ? err.message : "Sign-in failed";
      }
    });
    box.append(el("p", { class: "status-line" }, "Enter your workspace access token to continue."), form);
  } else {
    box.append(
      el(
        "p",
        { class: "status-line" },
        "Access is locked. Configure OIDC, APP_ACCESS_TOKEN, or ALLOW_UNAUTHENTICATED_ACCESS=1.",
      ),
    );
  }
  root.replaceChildren(box);
}

function render(): void {
  const root = document.getElementById("app");
  if (!root) return;
  if (!state.auth) {
    root.replaceChildren(el("div", { class: "empty-state" }, "Loading..."));
    return;
  }
  if (!state.auth.authenticated) {
    renderAuthGate(root);
    return;
  }

  const shell = el("div", { class: "shell" });

  // Sidebar
  const sidebar = el("aside", { class: "sidebar" });
  const themeBtn = el(
    "button",
    { class: "btn btn-sm", type: "button" },
    state.theme === "dark" ? "Light" : "Dark",
  );
  themeBtn.addEventListener("click", () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    applyTheme();
    render();
  });

  sidebar.append(
    el(
      "div",
      { class: "brand-bar" },
      el("div", { class: "brand-id" }, el("img", { src: "/icon.svg", alt: "Takos Analytics" }), "Takos Analytics"),
      themeBtn,
    ),
  );

  const controls = el("div", { class: "sidebar-controls" });
  const toggleCreateBtn = el(
    "button",
    { class: "btn btn-primary", type: "button" },
    state.creatingSite ? "Cancel" : "+ New site",
  );
  toggleCreateBtn.addEventListener("click", () => {
    state.creatingSite = !state.creatingSite;
    state.confirmDeleteSiteId = null;
    state.error = "";
    render();
  });
  controls.append(toggleCreateBtn);

  if (state.creatingSite) {
    const newNameIn = el("input", {
      class: "input",
      placeholder: "Site name (e.g. Docs)",
      value: state.newSiteName,
      maxlength: "160",
    });
    newNameIn.addEventListener("input", () => {
      state.newSiteName = newNameIn.value;
    });
    const newDomIn = el("input", {
      class: "input mono",
      placeholder: "Domain (e.g. docs.example.com)",
      value: state.newSiteDomain,
      maxlength: "253",
    });
    newDomIn.addEventListener("input", () => {
      state.newSiteDomain = newDomIn.value;
    });
    const createSubmit = el("button", { class: "btn btn-sm", type: "submit" }, "Create site");
    const newForm = el("form", { class: "new-site-box" }, newNameIn, newDomIn, createSubmit);
    newForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      state.error = "";
      state.confirmDeleteSiteId = null;
      try {
        const res = await api<{ site: SiteRecord }>("/api/sites", {
          method: "POST",
          body: JSON.stringify({
            name: state.newSiteName.trim() || state.newSiteDomain.trim(),
            domain: state.newSiteDomain.trim() || undefined,
          }),
        });
        state.creatingSite = false;
        state.newSiteName = "";
        state.newSiteDomain = "";
        state.activeTab = "settings";
        selectSite(res.site);
        await loadSites();
      } catch (err) {
        state.error = err instanceof Error ? err.message : "Failed to create site";
        render();
      }
    });
    controls.append(newForm);
    // Always surface creation errors inside the sidebar even when no site exists yet (P2-12)
    if (state.error && !state.draftSite) {
      controls.append(el("div", { class: "text-danger" }, state.error));
    }
  }
  sidebar.append(controls);

  const list = el("div", { class: "site-list" });
  if (state.sites.length === 0) {
    list.append(el("div", { class: "status-line" }, "No sites yet. Add your first site above."));
  } else {
    for (const s of state.sites) {
      const btn = el(
        "button",
        { class: `site-item${s.id === state.selectedSiteId ? " active" : ""}`, type: "button" },
        el("div", { class: "site-item-title" }, s.name),
        el(
          "div",
          { class: "site-item-meta" },
          el("span", { class: "mono" }, s.domain || s.site_key),
          el(
            "span",
            { class: `badge ${s.is_active ? "badge-active" : "badge-paused"}` },
            s.is_active ? `${fmtNum(s.pageviews_30d ?? 0)} / 30d` : "paused",
          ),
        ),
      );
      btn.addEventListener("click", () => {
        selectSite(s);
        render();
      });
      list.append(btn);
    }
    if (state.sites.length < state.sitesTotal) {
      const moreBtn = el(
        "button",
        { class: "btn btn-sm", type: "button" },
        state.loadingMoreSites ? "Loading..." : `Load more (${state.sites.length}/${state.sitesTotal})`,
      );
      moreBtn.disabled = state.loadingMoreSites;
      moreBtn.addEventListener("click", () => {
        void loadMoreSites();
      });
      list.append(moreBtn);
    }
  }
  sidebar.append(list);

  const footer = el(
    "div",
    { class: "sidebar-footer" },
    el("span", { class: "status-line" }, `${state.sitesTotal} site(s)`),
  );
  if (state.auth.authMode === "oidc" || state.auth.authMode === "token") {
    const logoutBtn = el("button", { class: "btn btn-sm", type: "button" }, "Sign out");
    logoutBtn.addEventListener("click", async () => {
      await api("/api/auth/logout", { method: "POST" });
      await bootstrap();
    });
    footer.append(logoutBtn);
  }
  sidebar.append(footer);
  shell.append(sidebar);

  // Main pane
  const main = el("main", { class: "main-pane" });
  const activeSite = state.draftSite;
  const persistedSite = state.selectedSite ?? activeSite;

  if (!activeSite || !persistedSite) {
    const emptyBox = el(
      "div",
      { class: "empty-state" },
      el("h2", { class: "toolbar-title" }, "Privacy-First Web Analytics"),
      el(
        "p",
        { class: "status-line" },
        "Create a site in the sidebar to generate a < 2 KB cookie-less embed script and view traffic stats.",
      ),
    );
    if (state.error) {
      emptyBox.append(el("div", { class: "text-danger" }, state.error));
    }
    main.append(emptyBox);
  } else {
    const overviewBtn = el(
      "button",
      { class: `tab-btn${state.activeTab === "overview" ? " active" : ""}`, type: "button" },
      "Overview",
    );
    overviewBtn.addEventListener("click", () => {
      state.activeTab = "overview";
      state.message = "";
      state.error = "";
      render();
      void loadStats();
    });

    const settingsBtn = el(
      "button",
      { class: `tab-btn${state.activeTab === "settings" ? " active" : ""}`, type: "button" },
      "Settings & Embed",
    );
    settingsBtn.addEventListener("click", () => {
      state.activeTab = "settings";
      state.message = "";
      state.error = "";
      render();
    });

    main.append(
      el(
        "header",
        { class: "toolbar" },
        el(
          "div",
          { class: "toolbar-left" },
          el("h1", { class: "toolbar-title" }, persistedSite.name),
          el("span", { class: "badge mono" }, persistedSite.site_key),
          el(
            "span",
            { class: `badge ${persistedSite.is_active ? "badge-active" : "badge-paused"}` },
            persistedSite.is_active ? "active" : "paused",
          ),
        ),
        el("div", { class: "toolbar-right" }, el("div", { class: "tabs" }, overviewBtn, settingsBtn)),
      ),
      state.activeTab === "overview" ? renderOverview(persistedSite) : renderSettings(activeSite),
    );
  }

  shell.append(main);
  root.replaceChildren(shell);
}

async function bootstrap(): Promise<void> {
  applyTheme();
  try {
    state.auth = await api<AuthStatus>("/api/auth/status");
  } catch {
    state.auth = { authenticated: false, authMode: "locked", loginUrl: null };
  }
  render();
  if (state.auth.authenticated) {
    await loadSites();
  }
}

void bootstrap();
