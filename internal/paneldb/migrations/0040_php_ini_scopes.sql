-- 0040_php_ini_scopes.sql: Multi-scope php.ini configuration (platform global, account global Web+CLI, website-specific, and CLI-only).

CREATE TABLE IF NOT EXISTS public.platform_php_settings (
    id                smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    global_directives jsonb NOT NULL DEFAULT '{}',
    cli_directives    jsonb NOT NULL DEFAULT '{}',
    updated_at        timestamptz NOT NULL DEFAULT now()
);

INSERT INTO public.platform_php_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

ALTER TABLE public.accounts
    ADD COLUMN IF NOT EXISTS php_cli_ini jsonb NOT NULL DEFAULT '{}';

ALTER TABLE public.domains
    ADD COLUMN IF NOT EXISTS php_ini jsonb NOT NULL DEFAULT '{}';

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panel_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.platform_php_settings TO panel_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panel_readonly') THEN
        GRANT SELECT ON TABLE public.platform_php_settings TO panel_readonly;
    END IF;
END $$;
