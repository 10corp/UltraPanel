-- Extended feature coverage: Custom/EV SSL + pending CSRs, site TLS/WAF/Bot/BasicAuth controls,
-- nftables firewall rules, pre/post event hooks, alert notification channels, mail autoresponders,
-- MySQL remote host allowlist, white-label branding/locale, and login captcha settings.

ALTER TABLE domains
    ADD COLUMN IF NOT EXISTS force_https         boolean NOT NULL DEFAULT true,
    ADD COLUMN IF NOT EXISTS min_tls_version     text    NOT NULL DEFAULT '1.2' CHECK (min_tls_version IN ('1.2', '1.3')),
    ADD COLUMN IF NOT EXISTS waf_paranoia        integer NOT NULL DEFAULT 1 CHECK (waf_paranoia BETWEEN 1 AND 4),
    ADD COLUMN IF NOT EXISTS blocked_user_agents text[]  NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS basic_auth          jsonb   NOT NULL DEFAULT '[]';

CREATE TABLE IF NOT EXISTS pending_csrs (
    id                uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id        uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    domain_id         uuid NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    key_algorithm     text NOT NULL,
    public_key_sha256 text NOT NULL,
    csr_pem           text NOT NULL,
    priv_key_enc      bytea NOT NULL,
    created_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS pending_csrs_pubfp_idx ON pending_csrs (domain_id, public_key_sha256);

CREATE TABLE IF NOT EXISTS custom_certificates (
    id                     uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id             uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    domain_id              uuid NOT NULL UNIQUE REFERENCES domains(id) ON DELETE CASCADE,
    fullchain_pem          text NOT NULL,
    priv_key_enc           bytea NOT NULL,
    is_ev                  boolean NOT NULL DEFAULT false,
    ev_org                 text NOT NULL DEFAULT '',
    ev_serial              text NOT NULL DEFAULT '',
    issuer                 text NOT NULL DEFAULT '',
    serial                 text NOT NULL,
    not_before             timestamptz NOT NULL,
    not_after              timestamptz NOT NULL,
    last_expiry_alert_days integer NOT NULL DEFAULT 0,
    created_at             timestamptz NOT NULL DEFAULT now(),
    updated_at             timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS firewall_rules (
    id         uuid PRIMARY KEY DEFAULT uuidv7(),
    comment    text NOT NULL DEFAULT '',
    direction  text NOT NULL CHECK (direction IN ('in', 'out')),
    action     text NOT NULL CHECK (action IN ('allow', 'deny', 'ratelimit')),
    proto      text NOT NULL CHECK (proto IN ('tcp', 'udp', 'any')),
    port_spec  text NOT NULL DEFAULT '',
    cidr       text NOT NULL DEFAULT '',
    rate_limit text NOT NULL DEFAULT '',
    enabled    boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS event_hooks (
    id          uuid PRIMARY KEY DEFAULT uuidv7(),
    name        text NOT NULL,
    event       text NOT NULL,
    phase       text NOT NULL CHECK (phase IN ('pre', 'post')),
    target_type text NOT NULL CHECK (target_type IN ('webhook', 'exec')),
    target      text NOT NULL,
    secret_enc  bytea,
    enabled     boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS notification_channels (
    id         uuid PRIMARY KEY DEFAULT uuidv7(),
    name       text NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('smtp', 'webhook', 'telegram', 'slack')),
    events     text[] NOT NULL DEFAULT '{}',
    config_enc bytea NOT NULL,
    enabled    boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS mail_autoresponders (
    mailbox_id uuid PRIMARY KEY REFERENCES mailboxes(id) ON DELETE CASCADE,
    enabled    boolean NOT NULL DEFAULT false,
    subject    text NOT NULL DEFAULT '',
    body       text NOT NULL DEFAULT '',
    days       integer NOT NULL DEFAULT 7 CHECK (days BETWEEN 1 AND 90),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS database_remote_hosts (
    id               uuid PRIMARY KEY DEFAULT uuidv7(),
    database_user_id uuid NOT NULL REFERENCES database_users(id) ON DELETE CASCADE,
    host_pattern     text NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (database_user_id, host_pattern)
);

CREATE TABLE IF NOT EXISTS panel_branding (
    id             integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    brand_name     text NOT NULL DEFAULT 'UltraPanel',
    light_logo_url text NOT NULL DEFAULT '',
    dark_logo_url  text NOT NULL DEFAULT '',
    favicon_url    text NOT NULL DEFAULT '',
    logout_url     text NOT NULL DEFAULT '',
    default_locale text NOT NULL DEFAULT 'en',
    updated_at     timestamptz NOT NULL DEFAULT now()
);
INSERT INTO panel_branding (id) VALUES (1) ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS captcha_settings (
    id         integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    provider   text NOT NULL DEFAULT 'none' CHECK (provider IN ('none', 'turnstile', 'recaptcha')),
    site_key   text NOT NULL DEFAULT '',
    secret_enc bytea,
    updated_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO captcha_settings (id) VALUES (1) ON CONFLICT DO NOTHING;
