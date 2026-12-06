-- Phase 3b (docs/plans/phase-3b.md §4): the opt-out list, admin trust anchors and the indexes for
-- history, per-target pages, "Do not keep" expiry and orphan-certificate cleanup.

CREATE TABLE opt_out (
  suffix     TEXT PRIMARY KEY,           -- lowercase A-label, at least two labels (allowlist suffix rules, D-093)
  note       TEXT,                       -- at most 200 printable characters, admin only
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE trust_anchors (             -- internal mode only (G36)
  sha256   TEXT PRIMARY KEY,
  pem      TEXT NOT NULL,                -- public certificate, re-encoded from the parsed DER
  subject  TEXT NOT NULL,
  label    TEXT NOT NULL,                -- at most 64 printable characters
  added_by TEXT NOT NULL,
  added_at TEXT NOT NULL
);

CREATE INDEX scans_target  ON scans(target, port, created_at DESC);
CREATE INDEX scans_history ON scans(created_at DESC, id DESC);
CREATE INDEX scans_expires ON scans(expires_at) WHERE expires_at IS NOT NULL;
CREATE INDEX scan_certificates_cert ON scan_certificates(cert_sha256);
