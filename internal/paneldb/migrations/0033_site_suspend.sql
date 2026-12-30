-- Per-site single-domain suspension state (independent of account-wide suspension).
ALTER TABLE domains
    ADD COLUMN IF NOT EXISTS suspended boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS suspended_reason text;
