-- AutoSSL exclusion flag and pending_dns / excluded certificate states.
ALTER TABLE domains
    ADD COLUMN IF NOT EXISTS autossl_excluded boolean NOT NULL DEFAULT false;

ALTER TABLE certificates
    DROP CONSTRAINT IF EXISTS certificates_status_check;

ALTER TABLE certificates
    ADD CONSTRAINT certificates_status_check
    CHECK (status IN ('pending','pending_dns','issued','failed','expired','excluded'));
