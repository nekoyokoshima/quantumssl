-- Phase 3a schema (docs/plans/phase-3a.md §14). schema_migrations is created by the migration
-- runner itself, before any migration runs.
-- Times are UTC text in one fixed-width layout (store.timeLayout), so they sort as strings.

CREATE TABLE scans (
  id             TEXT PRIMARY KEY,
  kind           TEXT NOT NULL CHECK (kind IN ('tls','cert','ssh','config','pcap')),
  target         TEXT NOT NULL,          -- host normalized: lowercase, no trailing dot (tls); leaf subject (cert)
  port           INTEGER CHECK (port BETWEEN 1 AND 65535),
  sni            TEXT,
  starttls       TEXT,
  profile        TEXT NOT NULL CHECK (profile IN ('cnsa2','nist')),
  grade          TEXT,
  score          INTEGER,                -- ten-thousandths of a point (D-059, exact)
  baseline_grade TEXT,
  source         TEXT NOT NULL CHECK (source IN ('portal','cli')),
  submitted_by   TEXT NOT NULL,
  tool_version   TEXT NOT NULL,
  rules_version  TEXT NOT NULL,
  rating_version TEXT NOT NULL,
  created_at     TEXT NOT NULL,          -- queue time
  started_at     TEXT,
  finished_at    TEXT,
  status         TEXT NOT NULL CHECK (status IN ('queued','running','done','error')),
  error          TEXT,                   -- never contains IP addresses (A2)
  result_json    TEXT,                   -- report.Report with one item; NULL until done; at most 256 KiB (D-092)
  probe_json     TEXT,                   -- TLS probe evidence (G16); never served, contains addresses; at most 1 MiB
  reuse_of       TEXT REFERENCES scans(id) ON DELETE SET NULL,  -- derived scan's source (G16)
  listed         INTEGER NOT NULL DEFAULT 1 CHECK (listed IN (0,1)),  -- 3b hostname lookup, "Do not keep"
  expires_at     TEXT                    -- 3b "Do not keep" expiry; NULL = normal retention
);
CREATE INDEX scans_created ON scans(created_at DESC);
CREATE INDEX scans_lookup  ON scans(target, port, profile, created_at DESC);
CREATE INDEX scans_status  ON scans(status);

CREATE TABLE findings (
  id         INTEGER PRIMARY KEY,
  scan_id    TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  action     INTEGER CHECK (action BETWEEN 1 AND 6),
  category   TEXT NOT NULL,
  item       TEXT NOT NULL,
  status     TEXT NOT NULL,
  detail     TEXT,
  source_ref TEXT                        -- the finding's sources joined with ", "
);
CREATE INDEX findings_scan ON findings(scan_id);

CREATE TABLE certificates (
  sha256     TEXT PRIMARY KEY,
  pem        TEXT NOT NULL,              -- public certificate only, re-encoded from DER
  subject    TEXT NOT NULL,
  issuer     TEXT NOT NULL,
  not_after  TEXT NOT NULL,
  key_alg    TEXT NOT NULL,
  sig_alg    TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen  TEXT NOT NULL
);

CREATE TABLE scan_certificates (
  scan_id     TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  cert_sha256 TEXT NOT NULL REFERENCES certificates(sha256),
  chain_kind  TEXT NOT NULL,             -- graded, or ml-dsa/browser/classical/any for "Also served"
  position    INTEGER NOT NULL,
  PRIMARY KEY (scan_id, chain_kind, position)
);

CREATE TABLE tokens (
  id           TEXT PRIMARY KEY,
  name         TEXT NOT NULL,
  hash         BLOB NOT NULL UNIQUE,     -- SHA-256 of the token
  scopes       TEXT NOT NULL,            -- space-separated: read scan admin report
  created_by   TEXT NOT NULL,
  created_at   TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at   TEXT
);

CREATE TABLE sessions (
  id_hash    BLOB PRIMARY KEY,           -- SHA-256 of the cookie value
  actor      TEXT NOT NULL,              -- token:<name>, proxy:<user> or admin (G27); never anonymous
  scopes     TEXT NOT NULL,
  token_id   TEXT REFERENCES tokens(id) ON DELETE CASCADE,
  csrf       TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);
CREATE INDEX sessions_expires ON sessions(expires_at);

CREATE TABLE audit_log (
  id        INTEGER PRIMARY KEY,
  at        TEXT NOT NULL,
  actor     TEXT NOT NULL,
  client_ip TEXT,                        -- truncated for anonymous (§10)
  action    TEXT NOT NULL,
  detail    TEXT
);
CREATE INDEX audit_at ON audit_log(at DESC);

CREATE TABLE settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
