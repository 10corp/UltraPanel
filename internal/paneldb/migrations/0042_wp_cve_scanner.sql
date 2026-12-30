-- 0042_wp_cve_scanner.sql: WordPress CVE vulnerability feed cache (Class 5) + scoped tenant WP scan history & findings (Class 1 RLS).

CREATE TABLE IF NOT EXISTS public.wp_vuln_advisories (
    id              text PRIMARY KEY,
    software_kind   text NOT NULL CHECK (software_kind IN ('core', 'plugin', 'theme')),
    slug            text NOT NULL,
    title           text NOT NULL,
    cve_id          text NOT NULL DEFAULT '',
    severity        text NOT NULL DEFAULT 'medium' CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    cvss_score      double precision NOT NULL DEFAULT 0,
    affected_ranges jsonb NOT NULL DEFAULT '[]',
    fixed_in        text NOT NULL DEFAULT '',
    reference_url   text NOT NULL DEFAULT '',
    source          text NOT NULL DEFAULT 'wpvulnerability',
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS wp_vuln_advisories_lookup_idx
    ON public.wp_vuln_advisories (software_kind, slug);

CREATE TABLE IF NOT EXISTS public.wp_vuln_sync_state (
    id             smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    last_synced_at timestamptz,
    status         text NOT NULL DEFAULT 'never',
    last_error     text NOT NULL DEFAULT '',
    advisory_count integer NOT NULL DEFAULT 0,
    source         text NOT NULL DEFAULT 'wpvulnerability'
);

INSERT INTO public.wp_vuln_sync_state (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

ALTER TABLE public.accounts
    ADD COLUMN IF NOT EXISTS wp_cve_scan_schedule text NOT NULL DEFAULT 'daily'
        CHECK (wp_cve_scan_schedule IN ('off', 'daily', 'weekly'));

CREATE TABLE IF NOT EXISTS public.wp_vuln_scans (
    id               uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id       uuid NOT NULL REFERENCES public.accounts(id) ON DELETE CASCADE,
    domain_id        uuid REFERENCES public.domains(id) ON DELETE SET NULL,
    status           text NOT NULL CHECK (status IN ('succeeded', 'failed')),
    installs_count   integer NOT NULL DEFAULT 0 CHECK (installs_count >= 0),
    vulnerable_count integer NOT NULL DEFAULT 0 CHECK (vulnerable_count >= 0),
    summary          text NOT NULL DEFAULT '',
    started_at       timestamptz NOT NULL DEFAULT now(),
    finished_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS wp_vuln_scans_account_idx
    ON public.wp_vuln_scans (account_id, started_at DESC);

CREATE TABLE IF NOT EXISTS public.wp_vuln_findings (
    id                uuid PRIMARY KEY DEFAULT uuidv7(),
    scan_id           uuid NOT NULL REFERENCES public.wp_vuln_scans(id) ON DELETE CASCADE,
    account_id        uuid NOT NULL REFERENCES public.accounts(id) ON DELETE CASCADE,
    domain_id         uuid REFERENCES public.domains(id) ON DELETE CASCADE,
    docroot           text NOT NULL,
    software_kind     text NOT NULL CHECK (software_kind IN ('core', 'plugin', 'theme')),
    slug              text NOT NULL,
    software_name     text NOT NULL DEFAULT '',
    installed_version text NOT NULL,
    fixed_in          text NOT NULL DEFAULT '',
    cve_id            text NOT NULL DEFAULT '',
    severity          text NOT NULL DEFAULT 'medium' CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    cvss_score        double precision NOT NULL DEFAULT 0,
    title             text NOT NULL,
    reference_url     text NOT NULL DEFAULT '',
    status            text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'fixed', 'ignored')),
    detected_at       timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS wp_vuln_findings_account_idx
    ON public.wp_vuln_findings (account_id, status, severity, updated_at DESC);

CREATE INDEX IF NOT EXISTS wp_vuln_findings_scan_idx
    ON public.wp_vuln_findings (scan_id);

CREATE INDEX IF NOT EXISTS wp_vuln_findings_domain_idx
    ON public.wp_vuln_findings (domain_id)
    WHERE domain_id IS NOT NULL;

ALTER TABLE public.wp_vuln_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.wp_vuln_scans FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS wp_vuln_scans_scope_isolation ON public.wp_vuln_scans;
CREATE POLICY wp_vuln_scans_scope_isolation ON public.wp_vuln_scans
    FOR ALL
    USING (public.app_account_in_scope(account_id))
    WITH CHECK (public.app_account_in_scope(account_id));

ALTER TABLE public.wp_vuln_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.wp_vuln_findings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS wp_vuln_findings_scope_isolation ON public.wp_vuln_findings;
CREATE POLICY wp_vuln_findings_scope_isolation ON public.wp_vuln_findings
    FOR ALL
    USING (public.app_account_in_scope(account_id))
    WITH CHECK (public.app_account_in_scope(account_id));

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panel_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.wp_vuln_advisories TO panel_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.wp_vuln_sync_state TO panel_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.wp_vuln_scans TO panel_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.wp_vuln_findings TO panel_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panel_readonly') THEN
        GRANT SELECT ON TABLE public.wp_vuln_advisories TO panel_readonly;
        GRANT SELECT ON TABLE public.wp_vuln_sync_state TO panel_readonly;
        GRANT SELECT ON TABLE public.wp_vuln_scans TO panel_readonly;
        GRANT SELECT ON TABLE public.wp_vuln_findings TO panel_readonly;
    END IF;
END $$;
