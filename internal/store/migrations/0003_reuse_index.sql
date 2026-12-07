-- Deleting a scan looks for the scans graded from it (reuse_of, ON DELETE SET NULL). Without an index
-- that reads the whole table for every deleted row: 1,000 results out of 5,000 took 8 seconds, with
-- the only writer connection held. Most scans have no source, so the index holds only those that do.
CREATE INDEX scans_reuse ON scans(reuse_of) WHERE reuse_of IS NOT NULL;
