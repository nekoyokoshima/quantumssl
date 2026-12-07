-- Review 8. origin: the scan whose probe a result was graded from, or the scan itself. Unlike reuse_of it
-- stays when that scan is deleted, so "Delete a result" still finds every result of one probe (R8-I2).
ALTER TABLE scans ADD COLUMN origin TEXT;
UPDATE scans SET origin = COALESCE(reuse_of, id);
CREATE TRIGGER scans_set_origin AFTER INSERT ON scans BEGIN
  UPDATE scans SET origin = COALESCE(NEW.reuse_of, NEW.id) WHERE id = NEW.id; -- reuse_of always names the scan that probed
END;
CREATE INDEX scans_origin ON scans(origin);

-- The per-host window looks at what started lately, not at a host's whole history (R8-L4).
CREATE INDEX scans_started ON scans(started_at) WHERE started_at IS NOT NULL;
