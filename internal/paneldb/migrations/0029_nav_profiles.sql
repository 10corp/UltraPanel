-- 0029_nav_profiles.sql: Persist server_profile and optional module_overrides JSONB
-- so internal/nav.NewRegistry reloads deterministically when admins toggle modules.

CREATE TABLE IF NOT EXISTS panel_profile_settings (
    id               smallint PRIMARY KEY CHECK (id = 1),
    server_profile   text NOT NULL DEFAULT 'full_stack'
                     CHECK (server_profile IN ('full_stack', 'web_only', 'mail_only', 'dns_only')),
    module_overrides jsonb NOT NULL DEFAULT '{}'::jsonb
                     CHECK (jsonb_typeof(module_overrides) = 'object'),
    updated_at       timestamptz NOT NULL DEFAULT now()
);

INSERT INTO panel_profile_settings (id, server_profile, module_overrides)
VALUES (1, 'full_stack', '{}'::jsonb)
ON CONFLICT (id) DO NOTHING;
