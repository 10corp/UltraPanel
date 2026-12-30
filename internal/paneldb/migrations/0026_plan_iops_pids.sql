-- Plan-level IOPS throttle (IOReadIOPSMax / IOWriteIOPSMax on user-<uid>.slice and Quadlets).
-- plans.tasks_max already exists; default iops_limit = 0 (unlimited).

ALTER TABLE plans
    ADD COLUMN IF NOT EXISTS iops_limit integer NOT NULL DEFAULT 0 CHECK (iops_limit >= 0);
