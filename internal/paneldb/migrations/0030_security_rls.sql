-- Fail-closed PostgreSQL Row-Level Security (RLS) across all tenant/reseller-scoped tables
-- (Classes 1, 2, and 3) plus FK supporting indexes and append-only audit_log enforcement.

-- 1. Supporting FK indexes so RLS EXISTS checks remain index-backed at scale.
CREATE INDEX IF NOT EXISTS certificates_domain_idx ON public.certificates (domain_id);
CREATE INDEX IF NOT EXISTS databases_account_idx ON public.databases (account_id);
CREATE INDEX IF NOT EXISTS database_users_account_idx ON public.database_users (account_id);
CREATE INDEX IF NOT EXISTS database_grants_database_idx ON public.database_grants (database_id);
CREATE INDEX IF NOT EXISTS mailboxes_mail_domain_all_idx ON public.mailboxes (mail_domain_id);
CREATE INDEX IF NOT EXISTS mail_aliases_domain_idx ON public.mail_aliases (mail_domain_id);
CREATE INDEX IF NOT EXISTS mail_migrations_domain_idx ON public.mail_migrations (mail_domain_id);
CREATE INDEX IF NOT EXISTS cron_jobs_account_idx ON public.cron_jobs (account_id);
CREATE INDEX IF NOT EXISTS usage_samples_account_idx ON public.usage_samples (account_id, taken_at DESC);
CREATE INDEX IF NOT EXISTS pending_csrs_account_idx ON public.pending_csrs (account_id);
CREATE INDEX IF NOT EXISTS custom_certificates_account_idx ON public.custom_certificates (account_id);
CREATE INDEX IF NOT EXISTS backup_policy_destinations_dest_idx ON public.backup_policy_destinations (destination_id);
CREATE INDEX IF NOT EXISTS mail_quarantines_account_idx ON public.mail_quarantines (account_id) WHERE account_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS wp_preset_bundles_account_idx ON public.wp_preset_bundles (account_id) WHERE account_id IS NOT NULL;

-- 2. STABLE GUC-based scope helper functions (fail-closed when unset or empty).
CREATE OR REPLACE FUNCTION public.app_is_scope_all()
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT coalesce(current_setting('app.scope_all', true) = 'true', false);
$$;

CREATE OR REPLACE FUNCTION public.app_scope_account_id()
RETURNS uuid
LANGUAGE sql
STABLE
AS $$
    SELECT CASE
        WHEN coalesce(current_setting('app.scope_account_id', true), '') ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        THEN current_setting('app.scope_account_id', true)::uuid
        ELSE NULL::uuid
    END;
$$;

CREATE OR REPLACE FUNCTION public.app_scope_reseller_id()
RETURNS uuid
LANGUAGE sql
STABLE
AS $$
    SELECT CASE
        WHEN coalesce(current_setting('app.scope_reseller_id', true), '') ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        THEN current_setting('app.scope_reseller_id', true)::uuid
        ELSE NULL::uuid
    END;
$$;

CREATE OR REPLACE FUNCTION public.app_account_in_scope(target_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
    SELECT coalesce(
        target_id IS NOT NULL AND (
            public.app_is_scope_all()
            OR target_id = public.app_scope_account_id()
            OR (
                public.app_scope_reseller_id() IS NOT NULL
                AND EXISTS (
                    SELECT 1
                      FROM public.accounts a
                     WHERE a.id = target_id
                       AND a.reseller_id = public.app_scope_reseller_id()
                )
            )
        ),
        false
    );
$$;

-- 3. Class 1 (Direct account-owned tables): ENABLE + FORCE RLS.
-- NOTE: accounts intentionally avoids calling app_account_in_scope() to prevent self-recursion.
ALTER TABLE public.accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.accounts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS accounts_scope_isolation ON public.accounts;
CREATE POLICY accounts_scope_isolation ON public.accounts
    FOR ALL
    USING (
        public.app_is_scope_all()
        OR id = public.app_scope_account_id()
        OR (reseller_id IS NOT NULL AND reseller_id = public.app_scope_reseller_id())
    )
    WITH CHECK (
        public.app_is_scope_all()
        OR id = public.app_scope_account_id()
        OR (reseller_id IS NOT NULL AND reseller_id = public.app_scope_reseller_id())
    );

DO $$
DECLARE
    tbl text;
    class1_tables text[] := ARRAY[
        'domains',
        'databases',
        'database_users',
        'mail_domains',
        'dns_zones',
        'cron_jobs',
        'usage_samples',
        'account_moves',
        'account_imports',
        'sftp_keys',
        'malware_scans',
        'malware_findings',
        'pending_csrs',
        'custom_certificates',
        'app_deployments',
        'git_repositories',
        'dns_ddns_tokens'
    ];
BEGIN
    FOREACH tbl IN ARRAY class1_tables LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', tbl || '_scope_isolation', tbl);
        EXECUTE format(
            'CREATE POLICY %I ON public.%I FOR ALL USING (public.app_account_in_scope(account_id)) WITH CHECK (public.app_account_in_scope(account_id))',
            tbl || '_scope_isolation', tbl
        );
    END LOOP;
END $$;

-- 4. Class 2 (Indirect FK to Class 1 parent): ENABLE + FORCE RLS.
ALTER TABLE public.certificates ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.certificates FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS certificates_scope_isolation ON public.certificates;
CREATE POLICY certificates_scope_isolation ON public.certificates
    FOR ALL
    USING (EXISTS (SELECT 1 FROM public.domains d WHERE d.id = domain_id AND public.app_account_in_scope(d.account_id)))
    WITH CHECK (EXISTS (SELECT 1 FROM public.domains d WHERE d.id = domain_id AND public.app_account_in_scope(d.account_id)));

ALTER TABLE public.database_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.database_grants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS database_grants_scope_isolation ON public.database_grants;
CREATE POLICY database_grants_scope_isolation ON public.database_grants
    FOR ALL
    USING (
        EXISTS (
            SELECT 1
              FROM public.databases d
              JOIN public.database_users u ON u.id = database_user_id
             WHERE d.id = database_id
               AND public.app_account_in_scope(d.account_id)
               AND public.app_account_in_scope(u.account_id)
        )
    )
    WITH CHECK (
        EXISTS (
            SELECT 1
              FROM public.databases d
              JOIN public.database_users u ON u.id = database_user_id
             WHERE d.id = database_id
               AND public.app_account_in_scope(d.account_id)
               AND public.app_account_in_scope(u.account_id)
        )
    );

ALTER TABLE public.database_remote_hosts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.database_remote_hosts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS database_remote_hosts_scope_isolation ON public.database_remote_hosts;
CREATE POLICY database_remote_hosts_scope_isolation ON public.database_remote_hosts
    FOR ALL
    USING (EXISTS (SELECT 1 FROM public.database_users u WHERE u.id = database_user_id AND public.app_account_in_scope(u.account_id)))
    WITH CHECK (EXISTS (SELECT 1 FROM public.database_users u WHERE u.id = database_user_id AND public.app_account_in_scope(u.account_id)));

ALTER TABLE public.mailboxes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mailboxes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS mailboxes_scope_isolation ON public.mailboxes;
CREATE POLICY mailboxes_scope_isolation ON public.mailboxes
    FOR ALL
    USING (EXISTS (SELECT 1 FROM public.mail_domains md WHERE md.id = mail_domain_id AND public.app_account_in_scope(md.account_id)))
    WITH CHECK (EXISTS (SELECT 1 FROM public.mail_domains md WHERE md.id = mail_domain_id AND public.app_account_in_scope(md.account_id)));

ALTER TABLE public.mail_aliases ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mail_aliases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS mail_aliases_scope_isolation ON public.mail_aliases;
CREATE POLICY mail_aliases_scope_isolation ON public.mail_aliases
    FOR ALL
    USING (EXISTS (SELECT 1 FROM public.mail_domains md WHERE md.id = mail_domain_id AND public.app_account_in_scope(md.account_id)))
    WITH CHECK (EXISTS (SELECT 1 FROM public.mail_domains md WHERE md.id = mail_domain_id AND public.app_account_in_scope(md.account_id)));

ALTER TABLE public.mail_sieve_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mail_sieve_rules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS mail_sieve_rules_scope_isolation ON public.mail_sieve_rules;
CREATE POLICY mail_sieve_rules_scope_isolation ON public.mail_sieve_rules
    FOR ALL
    USING (
        EXISTS (
            SELECT 1
              FROM public.mailboxes b
              JOIN public.mail_domains md ON md.id = b.mail_domain_id
             WHERE b.id = mailbox_id
               AND public.app_account_in_scope(md.account_id)
        )
    )
    WITH CHECK (
        EXISTS (
            SELECT 1
              FROM public.mailboxes b
              JOIN public.mail_domains md ON md.id = b.mail_domain_id
             WHERE b.id = mailbox_id
               AND public.app_account_in_scope(md.account_id)
        )
    );

ALTER TABLE public.mail_migrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mail_migrations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS mail_migrations_scope_isolation ON public.mail_migrations;
CREATE POLICY mail_migrations_scope_isolation ON public.mail_migrations
    FOR ALL
    USING (
        EXISTS (
            SELECT 1
              FROM public.mail_domains md
              JOIN public.mailboxes b ON b.id = mailbox_id
             WHERE md.id = mail_domain_id
               AND b.mail_domain_id = md.id
               AND public.app_account_in_scope(md.account_id)
        )
    )
    WITH CHECK (
        EXISTS (
            SELECT 1
              FROM public.mail_domains md
              JOIN public.mailboxes b ON b.id = mailbox_id
             WHERE md.id = mail_domain_id
               AND b.mail_domain_id = md.id
               AND public.app_account_in_scope(md.account_id)
        )
    );

ALTER TABLE public.mail_autoresponders ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mail_autoresponders FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS mail_autoresponders_scope_isolation ON public.mail_autoresponders;
CREATE POLICY mail_autoresponders_scope_isolation ON public.mail_autoresponders
    FOR ALL
    USING (
        EXISTS (
            SELECT 1
              FROM public.mailboxes b
              JOIN public.mail_domains md ON md.id = b.mail_domain_id
             WHERE b.id = mailbox_id
               AND public.app_account_in_scope(md.account_id)
        )
    )
    WITH CHECK (
        EXISTS (
            SELECT 1
              FROM public.mailboxes b
              JOIN public.mail_domains md ON md.id = b.mail_domain_id
             WHERE b.id = mailbox_id
               AND public.app_account_in_scope(md.account_id)
        )
    );

ALTER TABLE public.dns_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.dns_records FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS dns_records_scope_isolation ON public.dns_records;
CREATE POLICY dns_records_scope_isolation ON public.dns_records
    FOR ALL
    USING (EXISTS (SELECT 1 FROM public.dns_zones z WHERE z.id = zone_id AND public.app_account_in_scope(z.account_id)))
    WITH CHECK (EXISTS (SELECT 1 FROM public.dns_zones z WHERE z.id = zone_id AND public.app_account_in_scope(z.account_id)));

-- 5. Class 3 (Mixed / nullable account_id or reseller_id tables): ENABLE + FORCE RLS.
ALTER TABLE public.billing_services ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.billing_services FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS billing_services_scope_isolation ON public.billing_services;
CREATE POLICY billing_services_scope_isolation ON public.billing_services
    FOR ALL
    USING (
        public.app_is_scope_all()
        OR public.app_account_in_scope(account_id)
        OR (reseller_id IS NOT NULL AND reseller_id = public.app_scope_reseller_id())
    )
    WITH CHECK (
        public.app_is_scope_all()
        OR public.app_account_in_scope(account_id)
        OR (reseller_id IS NOT NULL AND reseller_id = public.app_scope_reseller_id())
    );

ALTER TABLE public.backup_destinations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.backup_destinations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS backup_destinations_scope_isolation ON public.backup_destinations;
CREATE POLICY backup_destinations_scope_isolation ON public.backup_destinations
    FOR ALL
    USING (public.app_is_scope_all() OR (account_id IS NOT NULL AND public.app_account_in_scope(account_id)))
    WITH CHECK (public.app_is_scope_all() OR (account_id IS NOT NULL AND public.app_account_in_scope(account_id)));

ALTER TABLE public.backup_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.backup_policies FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS backup_policies_scope_isolation ON public.backup_policies;
CREATE POLICY backup_policies_scope_isolation ON public.backup_policies
    FOR ALL
    USING (public.app_is_scope_all() OR (account_id IS NOT NULL AND public.app_account_in_scope(account_id)))
    WITH CHECK (public.app_is_scope_all() OR (account_id IS NOT NULL AND public.app_account_in_scope(account_id)));

ALTER TABLE public.backup_policy_destinations ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.backup_policy_destinations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS backup_policy_destinations_scope_isolation ON public.backup_policy_destinations;
CREATE POLICY backup_policy_destinations_scope_isolation ON public.backup_policy_destinations
    FOR ALL
    USING (
        public.app_is_scope_all()
        OR EXISTS (
            SELECT 1
              FROM public.backup_policies p
              JOIN public.backup_destinations d ON d.id = destination_id
             WHERE p.id = policy_id
               AND p.account_id IS NOT NULL
               AND d.account_id = p.account_id
               AND public.app_account_in_scope(p.account_id)
        )
    )
    WITH CHECK (
        public.app_is_scope_all()
        OR EXISTS (
            SELECT 1
              FROM public.backup_policies p
              JOIN public.backup_destinations d ON d.id = destination_id
             WHERE p.id = policy_id
               AND p.account_id IS NOT NULL
               AND d.account_id = p.account_id
               AND public.app_account_in_scope(p.account_id)
        )
    );

ALTER TABLE public.backup_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.backup_runs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS backup_runs_scope_isolation ON public.backup_runs;
CREATE POLICY backup_runs_scope_isolation ON public.backup_runs
    FOR ALL
    USING (public.app_is_scope_all() OR (account_id IS NOT NULL AND public.app_account_in_scope(account_id)))
    WITH CHECK (public.app_is_scope_all() OR (account_id IS NOT NULL AND public.app_account_in_scope(account_id)));

ALTER TABLE public.mail_quarantines ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.mail_quarantines FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS mail_quarantines_scope_isolation ON public.mail_quarantines;
CREATE POLICY mail_quarantines_scope_isolation ON public.mail_quarantines
    FOR ALL
    USING (public.app_is_scope_all() OR (account_id IS NOT NULL AND public.app_account_in_scope(account_id)))
    WITH CHECK (public.app_is_scope_all() OR (account_id IS NOT NULL AND public.app_account_in_scope(account_id)));

-- Shared admin presets (account_id IS NULL) are readable by authenticated tenant/reseller scopes,
-- while unset GUCs still evaluate to false and mutations require app.scope_all.
ALTER TABLE public.wp_preset_bundles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.wp_preset_bundles FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS wp_preset_bundles_select_isolation ON public.wp_preset_bundles;
CREATE POLICY wp_preset_bundles_select_isolation ON public.wp_preset_bundles
    FOR SELECT
    USING (
        public.app_is_scope_all()
        OR (account_id IS NOT NULL AND public.app_account_in_scope(account_id))
        OR (account_id IS NULL AND (public.app_scope_account_id() IS NOT NULL OR public.app_scope_reseller_id() IS NOT NULL))
    );
DROP POLICY IF EXISTS wp_preset_bundles_insert_isolation ON public.wp_preset_bundles;
CREATE POLICY wp_preset_bundles_insert_isolation ON public.wp_preset_bundles
    FOR INSERT
    WITH CHECK (public.app_is_scope_all() OR (account_id IS NOT NULL AND public.app_account_in_scope(account_id)));
DROP POLICY IF EXISTS wp_preset_bundles_update_isolation ON public.wp_preset_bundles;
CREATE POLICY wp_preset_bundles_update_isolation ON public.wp_preset_bundles
    FOR UPDATE
    USING (public.app_is_scope_all() OR (account_id IS NOT NULL AND public.app_account_in_scope(account_id)))
    WITH CHECK (public.app_is_scope_all() OR (account_id IS NOT NULL AND public.app_account_in_scope(account_id)));
DROP POLICY IF EXISTS wp_preset_bundles_delete_isolation ON public.wp_preset_bundles;
CREATE POLICY wp_preset_bundles_delete_isolation ON public.wp_preset_bundles
    FOR DELETE
    USING (public.app_is_scope_all() OR (account_id IS NOT NULL AND public.app_account_in_scope(account_id)));

-- 6. Enforce append-only audit_log for runtime role when present.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panel_app') THEN
        EXECUTE 'REVOKE UPDATE, DELETE ON TABLE public.audit_log FROM panel_app';
    END IF;
END $$;
