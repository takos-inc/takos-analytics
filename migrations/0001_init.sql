-- Takos Analytics — Privacy-first, cookie-less web analytics schema
-- Compatible with Takoform Edge SQLiteDatabase/1.0.0 and Cloudflare D1

CREATE TABLE IF NOT EXISTS sites (
  id TEXT PRIMARY KEY,
  site_key TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  domain TEXT NOT NULL DEFAULT '',
  allowed_origins_json TEXT NOT NULL DEFAULT '[]',
  respect_dnt INTEGER NOT NULL DEFAULT 0,
  respect_gpc INTEGER NOT NULL DEFAULT 1,
  retention_days INTEGER NOT NULL DEFAULT 90,
  rate_limit_per_minute INTEGER NOT NULL DEFAULT 120,
  is_active INTEGER NOT NULL DEFAULT 1,
  min_visible_day TEXT NOT NULL DEFAULT '',
  last_pruned_day TEXT NOT NULL DEFAULT '',
  prune_lease_until INTEGER NOT NULL DEFAULT 0,
  revision INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sites_updated ON sites (updated_at DESC, id ASC);

-- Daily rotating cryptographic salts (UTC YYYY-MM-DD); never exposed via API or MCP.
CREATE TABLE IF NOT EXISTS daily_salts (
  day TEXT PRIMARY KEY,
  salt_hex TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- Privacy-safe pageview events (zero raw IP, zero full User-Agent, zero cookies, stripped query strings).
CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY,
  site_id TEXT NOT NULL,
  day TEXT NOT NULL,
  hour TEXT NOT NULL,
  created_at TEXT NOT NULL,
  visitor_hash TEXT NOT NULL,
  path TEXT NOT NULL,
  referrer_host TEXT NOT NULL DEFAULT '',
  utm_source TEXT NOT NULL DEFAULT '',
  utm_medium TEXT NOT NULL DEFAULT '',
  utm_campaign TEXT NOT NULL DEFAULT '',
  device_type TEXT NOT NULL DEFAULT 'other',
  os_family TEXT NOT NULL DEFAULT 'Other',
  browser_family TEXT NOT NULL DEFAULT 'Other',
  FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_events_site_day ON events (site_id, day);
CREATE INDEX IF NOT EXISTS idx_events_site_created ON events (site_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_events_site_day_visitor ON events (site_id, day, visitor_hash);

-- Pre-aggregated hourly pageviews and unique visitors
CREATE TABLE IF NOT EXISTS hourly_stats (
  site_id TEXT NOT NULL,
  hour TEXT NOT NULL,
  day TEXT NOT NULL,
  pageviews INTEGER NOT NULL DEFAULT 0,
  unique_visitors INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (site_id, hour),
  FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_hourly_stats_site_day ON hourly_stats (site_id, day);

CREATE TABLE IF NOT EXISTS hourly_visitors (
  site_id TEXT NOT NULL,
  hour TEXT NOT NULL,
  day TEXT NOT NULL,
  visitor_hash TEXT NOT NULL,
  PRIMARY KEY (site_id, hour, visitor_hash),
  FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_hourly_visitors_site_day ON hourly_visitors (site_id, day);

-- Per-day visitor pageview counter (powers exact daily uniques, bounce rate, avg pages/visitor)
CREATE TABLE IF NOT EXISTS daily_visitors (
  site_id TEXT NOT NULL,
  day TEXT NOT NULL,
  visitor_hash TEXT NOT NULL,
  pageviews INTEGER NOT NULL DEFAULT 1,
  PRIMARY KEY (site_id, day, visitor_hash),
  FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
);

-- Pre-aggregated daily top pages
CREATE TABLE IF NOT EXISTS daily_pages (
  site_id TEXT NOT NULL,
  day TEXT NOT NULL,
  path TEXT NOT NULL,
  pageviews INTEGER NOT NULL DEFAULT 0,
  unique_visitors INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (site_id, day, path),
  FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS daily_page_visitors (
  site_id TEXT NOT NULL,
  day TEXT NOT NULL,
  path TEXT NOT NULL,
  visitor_hash TEXT NOT NULL,
  PRIMARY KEY (site_id, day, path, visitor_hash),
  FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
);

-- Pre-aggregated daily referrers
CREATE TABLE IF NOT EXISTS daily_referrers (
  site_id TEXT NOT NULL,
  day TEXT NOT NULL,
  referrer_host TEXT NOT NULL,
  pageviews INTEGER NOT NULL DEFAULT 0,
  unique_visitors INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (site_id, day, referrer_host),
  FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS daily_referrer_visitors (
  site_id TEXT NOT NULL,
  day TEXT NOT NULL,
  referrer_host TEXT NOT NULL,
  visitor_hash TEXT NOT NULL,
  PRIMARY KEY (site_id, day, referrer_host, visitor_hash),
  FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
);

-- Pre-aggregated daily device / OS / browser breakdown
CREATE TABLE IF NOT EXISTS daily_devices (
  site_id TEXT NOT NULL,
  day TEXT NOT NULL,
  device_type TEXT NOT NULL,
  os_family TEXT NOT NULL,
  browser_family TEXT NOT NULL,
  pageviews INTEGER NOT NULL DEFAULT 0,
  unique_visitors INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (site_id, day, device_type, os_family, browser_family),
  FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS daily_device_visitors (
  site_id TEXT NOT NULL,
  day TEXT NOT NULL,
  device_type TEXT NOT NULL,
  os_family TEXT NOT NULL,
  browser_family TEXT NOT NULL,
  visitor_hash TEXT NOT NULL,
  PRIMARY KEY (site_id, day, device_type, os_family, browser_family, visitor_hash),
  FOREIGN KEY (site_id) REFERENCES sites (id) ON DELETE CASCADE
);

-- Salted fixed-minute rate-limit buckets (never stores raw IP addresses)
CREATE TABLE IF NOT EXISTS rate_limits (
  bucket_key TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits (window_start);
