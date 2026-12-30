-- TOTP 2FA, isolated SFTP keys & toggle, PHP ini overrides (7.4-8.6), Cron runner metadata,
-- Malware scans & quarantine vault, Sieve mail filters, and IMAP migration history.

ALTER TABLE principals
    ADD COLUMN totp_secret_enc bytea,
    ADD COLUMN totp_enabled boolean NOT NULL DEFAULT false;

CREATE TABLE totp_recovery_codes (
    id           uuid PRIMARY KEY DEFAULT uuidv7(),
    principal_id uuid NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    code_hash    bytea NOT NULL,
    used_at      timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX totp_recovery_principal_idx ON totp_recovery_codes (principal_id) WHERE used_at IS NULL;

ALTER TABLE accounts
    ADD COLUMN sftp_enabled boolean NOT NULL DEFAULT true,
    ADD COLUMN php_ini jsonb NOT NULL DEFAULT '{}',
    ADD COLUMN malware_scan_schedule text NOT NULL DEFAULT 'off' CHECK (malware_scan_schedule IN ('off','daily','weekly'));

ALTER TABLE plans
    ALTER COLUMN php_versions SET DEFAULT ARRAY['7.4','8.0','8.1','8.2','8.3','8.4','8.5','8.6'];

UPDATE plans
   SET php_versions = ARRAY['7.4','8.0','8.1','8.2','8.3','8.4','8.5','8.6']
 WHERE name = 'default'
   AND php_versions = ARRAY['8.3','8.4','8.5'];

CREATE TABLE sftp_keys (
    id          uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id  uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    label       text NOT NULL,
    public_key  text NOT NULL,
    fingerprint text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (account_id, label),
    UNIQUE (account_id, fingerprint)
);

ALTER TABLE cron_jobs
    ADD COLUMN description text NOT NULL DEFAULT '',
    ADD COLUMN cron_expr   text NOT NULL DEFAULT '',
    ADD COLUMN php_version text NOT NULL DEFAULT '',
    ADD COLUMN last_run_at timestamptz,
    ADD COLUMN last_exit   integer;

CREATE TABLE malware_scans (
    id            uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id    uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    engine        text NOT NULL CHECK (engine IN ('clamav','imunifyav')),
    status        text NOT NULL CHECK (status IN ('queued','running','succeeded','failed')),
    scanned_files bigint NOT NULL DEFAULT 0,
    infected_count integer NOT NULL DEFAULT 0,
    summary       text NOT NULL DEFAULT '',
    started_at    timestamptz NOT NULL DEFAULT now(),
    finished_at   timestamptz
);
CREATE INDEX malware_scans_account_idx ON malware_scans (account_id, started_at DESC);

CREATE TABLE malware_findings (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    scan_id         uuid NOT NULL REFERENCES malware_scans(id) ON DELETE CASCADE,
    account_id      uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    path            text NOT NULL,
    signature       text NOT NULL,
    action          text NOT NULL DEFAULT 'detected' CHECK (action IN ('detected','quarantined','restored','deleted')),
    quarantine_path text NOT NULL DEFAULT '',
    updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX malware_findings_account_idx ON malware_findings (account_id, updated_at DESC);

CREATE TABLE mail_sieve_rules (
    id           uuid PRIMARY KEY DEFAULT uuidv7(),
    mailbox_id   uuid NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    name         text NOT NULL,
    priority     integer NOT NULL DEFAULT 100 CHECK (priority BETWEEN 1 AND 9999),
    enabled      boolean NOT NULL DEFAULT true,
    match_field  text NOT NULL CHECK (match_field IN ('subject','from','to','header_spam')),
    match_op     text NOT NULL CHECK (match_op IN ('contains','is','matches')),
    match_value  text NOT NULL DEFAULT '',
    action       text NOT NULL CHECK (action IN ('fileinto','redirect','discard','reject')),
    action_value text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    UNIQUE (mailbox_id, name)
);
CREATE INDEX mail_sieve_mailbox_idx ON mail_sieve_rules (mailbox_id, priority, created_at);

CREATE TABLE mail_migrations (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    mail_domain_id  uuid NOT NULL REFERENCES mail_domains(id) ON DELETE CASCADE,
    mailbox_id      uuid NOT NULL REFERENCES mailboxes(id) ON DELETE CASCADE,
    source_host     text NOT NULL,
    source_port     integer NOT NULL DEFAULT 993 CHECK (source_port BETWEEN 1 AND 65535),
    source_tls      boolean NOT NULL DEFAULT true,
    source_user     text NOT NULL,
    status          text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','succeeded','failed')),
    copied_messages bigint NOT NULL DEFAULT 0,
    error           text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    finished_at     timestamptz
);
CREATE INDEX mail_migrations_mailbox_idx ON mail_migrations (mailbox_id, created_at DESC);

ALTER TABLE temp_links DROP CONSTRAINT IF EXISTS temp_links_purpose_check;
ALTER TABLE temp_links ADD CONSTRAINT temp_links_purpose_check
    CHECK (purpose IN ('sso','download','password_reset','email_verify','oauth_state','totp_login'));
