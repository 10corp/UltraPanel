-- Per-website Linux UID isolation: every primary and addon website gets its own unique UID
-- (>= 100000 from account_uid_seq), MCS label, cgroup v2 slice, and rootless containers.
ALTER TABLE domains
    ADD COLUMN IF NOT EXISTS unix_uid integer
        CHECK (unix_uid IS NULL OR unix_uid >= 100000);

UPDATE domains
   SET unix_uid = nextval('account_uid_seq')
 WHERE kind IN ('primary', 'addon') AND unix_uid IS NULL;

UPDATE domains
   SET unix_uid = NULL
 WHERE kind IN ('alias', 'subdomain') AND unix_uid IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS domains_unix_uid_uq
    ON domains (unix_uid)
    WHERE unix_uid IS NOT NULL;

ALTER TABLE cron_jobs
    ADD COLUMN IF NOT EXISTS domain_id uuid REFERENCES domains(id) ON DELETE SET NULL;

ALTER TABLE malware_findings
    ADD COLUMN IF NOT EXISTS unix_uid integer CHECK (unix_uid IS NULL OR unix_uid >= 100000);
