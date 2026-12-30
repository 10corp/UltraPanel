-- Multi-provider plug-and-play DNS integrations (per-site/per-zone override, encrypted secrets, fail-closed RLS)

CREATE TABLE IF NOT EXISTS public.dns_provider_profiles (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    owner_scope     text NOT NULL CHECK (owner_scope IN ('admin', 'reseller', 'account')),
    reseller_id     uuid REFERENCES public.principals(id) ON DELETE CASCADE,
    account_id      uuid REFERENCES public.accounts(id) ON DELETE CASCADE,
    provider        text NOT NULL,
    display_name    text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 80),
    is_default      boolean NOT NULL DEFAULT false,
    config          jsonb NOT NULL DEFAULT '{}'::jsonb,
    secret_enc      bytea NOT NULL,
    key_hint        text NOT NULL DEFAULT '',
    status          text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'error')),
    last_error      text NOT NULL DEFAULT '',
    last_checked_at timestamptz,
    deleted_at      timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CHECK (
        (owner_scope = 'admin'    AND reseller_id IS NULL     AND account_id IS NULL) OR
        (owner_scope = 'reseller' AND reseller_id IS NOT NULL AND account_id IS NULL) OR
        (owner_scope = 'account'  AND reseller_id IS NULL     AND account_id IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS dns_provider_profiles_acct_idx
    ON public.dns_provider_profiles (account_id)
    WHERE deleted_at IS NULL AND account_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS dns_provider_profiles_reseller_idx
    ON public.dns_provider_profiles (reseller_id)
    WHERE deleted_at IS NULL AND reseller_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS dns_provider_profiles_admin_default_uq
    ON public.dns_provider_profiles (owner_scope)
    WHERE owner_scope = 'admin' AND is_default AND deleted_at IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS dns_provider_profiles_reseller_default_uq
    ON public.dns_provider_profiles (reseller_id)
    WHERE owner_scope = 'reseller' AND is_default AND deleted_at IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS dns_provider_profiles_acct_default_uq
    ON public.dns_provider_profiles (account_id)
    WHERE owner_scope = 'account' AND is_default AND deleted_at IS NULL;

ALTER TABLE public.domains
    ADD COLUMN IF NOT EXISTS dns_provider_mode text NOT NULL DEFAULT 'inherit'
        CHECK (dns_provider_mode IN ('inherit', 'profile', 'local')),
    ADD COLUMN IF NOT EXISTS dns_provider_profile_id uuid REFERENCES public.dns_provider_profiles(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS acme_challenge_mode text NOT NULL DEFAULT 'http01'
        CHECK (acme_challenge_mode IN ('http01', 'dns01'));

CREATE INDEX IF NOT EXISTS domains_dns_provider_idx
    ON public.domains (dns_provider_profile_id)
    WHERE dns_provider_profile_id IS NOT NULL;

ALTER TABLE public.dns_zones
    ADD COLUMN IF NOT EXISTS provider_mode text NOT NULL DEFAULT 'inherit'
        CHECK (provider_mode IN ('inherit', 'profile', 'local')),
    ADD COLUMN IF NOT EXISTS provider_profile_id uuid REFERENCES public.dns_provider_profiles(id) ON DELETE SET NULL;

ALTER TABLE public.dns_zones
    ALTER COLUMN node_id DROP NOT NULL;

ALTER TABLE public.outbox
    ALTER COLUMN node_id DROP NOT NULL;

CREATE INDEX IF NOT EXISTS dns_zones_provider_idx
    ON public.dns_zones (provider_profile_id)
    WHERE provider_profile_id IS NOT NULL;

-- Fail-closed Class 3 mixed-scope RLS policy on dns_provider_profiles.
ALTER TABLE public.dns_provider_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.dns_provider_profiles FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS dns_provider_profiles_scope_isolation ON public.dns_provider_profiles;
CREATE POLICY dns_provider_profiles_scope_isolation ON public.dns_provider_profiles
    FOR ALL
    USING (
        public.app_is_scope_all()
        OR (account_id IS NOT NULL AND public.app_account_in_scope(account_id))
        OR (reseller_id IS NOT NULL AND reseller_id = public.app_scope_reseller_id())
    )
    WITH CHECK (
        public.app_is_scope_all()
        OR (owner_scope = 'account' AND account_id IS NOT NULL AND public.app_account_in_scope(account_id))
        OR (owner_scope = 'reseller' AND reseller_id IS NOT NULL AND public.app_scope_reseller_id() IS NOT NULL AND reseller_id = public.app_scope_reseller_id())
    );

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panel_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.dns_provider_profiles TO panel_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panel_readonly') THEN
        GRANT SELECT ON TABLE public.dns_provider_profiles TO panel_readonly;
    END IF;
END $$;
