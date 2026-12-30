-- ApisCP-Style Mail Security & Containerized Roundcube/SnappyMail SSO Toggle

ALTER TABLE mail_domains
    ADD COLUMN IF NOT EXISTS webmail_client text NOT NULL DEFAULT ''
        CHECK (webmail_client IN ('', 'roundcube', 'snappymail'));

ALTER TABLE mailboxes
    ADD COLUMN IF NOT EXISTS quarantined boolean NOT NULL DEFAULT false;

ALTER TABLE accounts
    ADD COLUMN IF NOT EXISTS mail_relay_quarantined boolean NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS mail_security_settings (
    id                            integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    default_webmail_client        text    NOT NULL DEFAULT 'roundcube' CHECK (default_webmail_client IN ('roundcube', 'snappymail')),
    outbound_quarantine_score     double precision NOT NULL DEFAULT 7.0,
    outbound_ratelimit_quarantine boolean NOT NULL DEFAULT true,
    updated_at                    timestamptz NOT NULL DEFAULT now()
);
INSERT INTO mail_security_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS mail_quarantines (
    id             uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id     uuid REFERENCES accounts(id) ON DELETE CASCADE,
    mail_domain_id uuid REFERENCES mail_domains(id) ON DELETE SET NULL,
    sender         text NOT NULL,
    reason         text NOT NULL,
    score          double precision NOT NULL DEFAULT 0,
    sample_subject text NOT NULL DEFAULT '',
    held_queue_ids text[] NOT NULL DEFAULT '{}',
    status         text NOT NULL DEFAULT 'quarantined' CHECK (status IN ('quarantined', 'released')),
    quarantined_at timestamptz NOT NULL DEFAULT now(),
    released_at    timestamptz,
    released_by    uuid REFERENCES principals(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS mail_quarantines_status_idx ON mail_quarantines (status, quarantined_at DESC);
