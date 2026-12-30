-- Store cgroup v2 io.stat counters and pids.current snapshots in usage_samples.
ALTER TABLE usage_samples
    ADD COLUMN IF NOT EXISTS io_read_bytes  bigint  NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS io_write_bytes bigint  NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS io_read_iops   bigint  NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS io_write_iops  bigint  NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS pids_current   integer NOT NULL DEFAULT 0;
