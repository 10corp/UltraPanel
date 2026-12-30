-- OpenPanel 100% Free Feature Parity:
-- 1-click CMS & non-PHP runtime app deployments (Node.js/Python/Ruby), Git repositories,
-- WordPress plugin/theme presets, DNS cluster secondaries & zone templates, and domain spam tuning.

ALTER TABLE domains
    ADD COLUMN IF NOT EXISTS app_port integer NOT NULL DEFAULT 0 CHECK (app_port = 0 OR (app_port BETWEEN 1024 AND 65535));

ALTER TABLE mail_domains
    ADD COLUMN IF NOT EXISTS spam_reject_score  double precision NOT NULL DEFAULT 15.0,
    ADD COLUMN IF NOT EXISTS spam_subject_score double precision NOT NULL DEFAULT 6.0;

CREATE TABLE IF NOT EXISTS app_deployments (
    id                  uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id          uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    domain_id           uuid REFERENCES domains(id) ON DELETE SET NULL,
    kind                text NOT NULL CHECK (kind IN ('cms', 'nodejs', 'python', 'ruby')),
    app_slug            text NOT NULL,
    name                text NOT NULL,
    runtime_version     text NOT NULL DEFAULT '',
    docroot             text NOT NULL,
    port                integer NOT NULL DEFAULT 0,
    startup_cmd         text NOT NULL DEFAULT '',
    status              text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'stopped', 'failed')),
    desired_generation  bigint NOT NULL DEFAULT 1,
    observed_generation bigint NOT NULL DEFAULT 0,
    created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS app_deployments_acct_idx ON app_deployments (account_id, created_at DESC);

CREATE TABLE IF NOT EXISTS git_repositories (
    id                 uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id         uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    domain_id          uuid REFERENCES domains(id) ON DELETE SET NULL,
    name               text NOT NULL,
    repo_url           text NOT NULL,
    branch             text NOT NULL DEFAULT 'main',
    deploy_dir         text NOT NULL,
    deploy_mode        text NOT NULL DEFAULT 'manual' CHECK (deploy_mode IN ('manual', 'auto')),
    webhook_token_hash text NOT NULL,
    last_commit        text NOT NULL DEFAULT '',
    last_status        text NOT NULL DEFAULT '',
    last_deployed_at   timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (account_id, name)
);

CREATE TABLE IF NOT EXISTS wp_preset_bundles (
    id         uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id uuid REFERENCES accounts(id) ON DELETE CASCADE,
    name       text NOT NULL,
    plugins    text[] NOT NULL DEFAULT '{}',
    themes     text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS dns_cluster_peers (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    name            text NOT NULL,
    ipv4            inet NOT NULL UNIQUE,
    port            integer NOT NULL DEFAULT 53 CHECK (port BETWEEN 1 AND 65535),
    tsig_key_name   text NOT NULL DEFAULT '',
    tsig_algo       text NOT NULL DEFAULT 'hmac-sha256',
    tsig_secret_enc bytea,
    enabled         boolean NOT NULL DEFAULT true,
    last_synced_at  timestamptz,
    last_status     text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS dns_zone_templates (
    id         uuid PRIMARY KEY DEFAULT uuidv7(),
    name       text NOT NULL UNIQUE,
    records    jsonb NOT NULL DEFAULT '[]',
    created_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO dns_zone_templates (name, records) VALUES (
    'Standard Web & Mail',
    '[
      {"name":"@","type":"A","ttl":3600,"priority":0,"content":"{server_ip}"},
      {"name":"www","type":"CNAME","ttl":3600,"priority":0,"content":"{domain}."},
      {"name":"@","type":"MX","ttl":3600,"priority":10,"content":"mail.{domain}."},
      {"name":"mail","type":"A","ttl":3600,"priority":0,"content":"{server_ip}"},
      {"name":"@","type":"TXT","ttl":3600,"priority":0,"content":"v=spf1 mx a ~all"}
    ]'::jsonb
) ON CONFLICT (name) DO NOTHING;
