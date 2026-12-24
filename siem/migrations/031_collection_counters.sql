-- Cumulative intake accounting per collection source.
--
-- collection_source_health describes only the latest attempt, so rows that Core
-- skipped, merged, or refused left no trace. Each delivery adds to these totals,
-- and received = inserted + duplicate + rejected + merged + failed always holds.
-- truncated annotates stored events and is not part of that sum.
--
-- source_dropped/capture_dropped count what a sensor discarded before delivery.
-- Sensors report totals since process start; source_epoch and the *_seen columns
-- hold the last report so that only the difference is added. The previous_* columns
-- hold the same for the epoch before it, whose last report may arrive late.
CREATE TABLE IF NOT EXISTS collection_source_counters (
    source_id             TEXT PRIMARY KEY,
    received_total        INTEGER NOT NULL DEFAULT 0,
    inserted_total        INTEGER NOT NULL DEFAULT 0,
    duplicate_total       INTEGER NOT NULL DEFAULT 0,
    rejected_total        INTEGER NOT NULL DEFAULT 0,
    merged_total          INTEGER NOT NULL DEFAULT 0,
    failed_total          INTEGER NOT NULL DEFAULT 0,
    truncated_total       INTEGER NOT NULL DEFAULT 0,
    source_dropped_total  INTEGER NOT NULL DEFAULT 0,
    capture_dropped_total INTEGER NOT NULL DEFAULT 0,
    source_epoch          TEXT NOT NULL DEFAULT '',
    source_dropped_seen   INTEGER NOT NULL DEFAULT 0,
    capture_dropped_seen  INTEGER NOT NULL DEFAULT 0,
    previous_epoch                TEXT NOT NULL DEFAULT '',
    previous_source_dropped_seen  INTEGER NOT NULL DEFAULT 0,
    previous_capture_dropped_seen INTEGER NOT NULL DEFAULT 0,
    last_reject_reason    TEXT NOT NULL DEFAULT '',
    updated_at            TIMESTAMP NOT NULL
);
