-- Reseller cPanel/WHM parity:
--   1. Custom Reseller Hosting Packages & Feature Lists (owner_reseller_id, max_subdomains, max_bandwidth_mb)
--   2. Reseller package pool controls (max_bandwidth_mb, allow_custom_plans, allow_overselling, allow_billing_api, allowed_features)
--   3. Monthly HTTP/HTTPS bandwidth tracking & auto-suspend quotas (usage_samples + account_bandwidth_monthly + Class 1 RLS)
--   4. Scoped & hardened WHMCS/Blesta billing integrations (reseller sandbox binding, plan whitelist, terminate guard)

-- 1. Feature sets owned globally (NULL) or by a specific reseller.
ALTER TABLE feature_sets
    ADD COLUMN IF NOT EXISTS owner_reseller_id uuid REFERENCES principals(id) ON DELETE CASCADE;

ALTER TABLE feature_sets
    DROP CONSTRAINT IF EXISTS feature_sets_name_key;

CREATE UNIQUE INDEX IF NOT EXISTS feature_sets_admin_name_uq
    ON feature_sets (name) WHERE owner_reseller_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS feature_sets_reseller_name_uq
    ON feature_sets (owner_reseller_id, name) WHERE owner_reseller_id IS NOT NULL;

CREATE OR REPLACE FUNCTION feature_sets_owner_is_reseller() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.owner_reseller_id IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM principals WHERE id = NEW.owner_reseller_id AND kind = 'reseller') THEN
        RAISE EXCEPTION 'feature_sets.owner_reseller_id must name a reseller' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS feature_sets_owner_is_reseller ON feature_sets;
CREATE TRIGGER feature_sets_owner_is_reseller
    BEFORE INSERT OR UPDATE OF owner_reseller_id ON feature_sets
    FOR EACH ROW EXECUTE FUNCTION feature_sets_owner_is_reseller();

-- Preserve existing access when granular feature manager keys are rolled out.
UPDATE feature_sets
   SET features = (
       SELECT array_agg(DISTINCT f ORDER BY f)
         FROM unnest(features || ARRAY['wordpress','git']) AS f
   )
 WHERE 'domains' = ANY(features)
   AND NOT ('wordpress' = ANY(features) AND 'git' = ANY(features));

UPDATE feature_sets
   SET features = (
       SELECT array_agg(DISTINCT f ORDER BY f)
         FROM unnest(features || ARRAY['terminal']) AS f
   )
 WHERE 'sftp' = ANY(features)
   AND NOT ('terminal' = ANY(features));

UPDATE feature_sets
   SET features = (
       SELECT array_agg(DISTINCT f ORDER BY f)
         FROM unnest(features || ARRAY['mycnf']) AS f
   )
 WHERE 'databases' = ANY(features)
   AND NOT ('mycnf' = ANY(features));

-- 2. Plans owned globally (NULL) or created by a reseller inside their package limits.
ALTER TABLE plans
    ADD COLUMN IF NOT EXISTS owner_reseller_id uuid REFERENCES principals(id) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS max_subdomains integer NOT NULL DEFAULT 0 CHECK (max_subdomains >= 0),
    ADD COLUMN IF NOT EXISTS max_bandwidth_mb bigint NOT NULL DEFAULT 0 CHECK (max_bandwidth_mb >= 0),
    ADD COLUMN IF NOT EXISTS bandwidth_suspend boolean NOT NULL DEFAULT false;

ALTER TABLE plans
    DROP CONSTRAINT IF EXISTS plans_name_key;

CREATE UNIQUE INDEX IF NOT EXISTS plans_admin_name_uq
    ON plans (name) WHERE owner_reseller_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS plans_reseller_name_uq
    ON plans (owner_reseller_id, name) WHERE owner_reseller_id IS NOT NULL;

CREATE OR REPLACE FUNCTION plans_owner_is_reseller() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.owner_reseller_id IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM principals WHERE id = NEW.owner_reseller_id AND kind = 'reseller') THEN
        RAISE EXCEPTION 'plans.owner_reseller_id must name a reseller' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS plans_owner_is_reseller ON plans;
CREATE TRIGGER plans_owner_is_reseller
    BEFORE INSERT OR UPDATE OF owner_reseller_id ON plans
    FOR EACH ROW EXECUTE FUNCTION plans_owner_is_reseller();

-- 3. Reseller package pool caps & self-service controls.
ALTER TABLE reseller_packages
    ADD COLUMN IF NOT EXISTS max_bandwidth_mb bigint NOT NULL DEFAULT 0 CHECK (max_bandwidth_mb >= 0),
    ADD COLUMN IF NOT EXISTS allow_custom_plans boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS allow_overselling boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS allow_billing_api boolean NOT NULL DEFAULT true,
    ADD COLUMN IF NOT EXISTS allowed_features text[];

-- 4. Bandwidth telemetry + monthly per-account rollups (Class 1 RLS).
ALTER TABLE usage_samples
    ADD COLUMN IF NOT EXISTS net_rx_bytes bigint NOT NULL DEFAULT 0 CHECK (net_rx_bytes >= 0),
    ADD COLUMN IF NOT EXISTS net_tx_bytes bigint NOT NULL DEFAULT 0 CHECK (net_tx_bytes >= 0);

CREATE TABLE IF NOT EXISTS public.account_bandwidth_monthly (
    account_id     uuid NOT NULL REFERENCES public.accounts(id) ON DELETE CASCADE,
    month          date NOT NULL,
    bytes_in       bigint NOT NULL DEFAULT 0 CHECK (bytes_in >= 0),
    bytes_out      bigint NOT NULL DEFAULT 0 CHECK (bytes_out >= 0),
    warned_80      boolean NOT NULL DEFAULT false,
    warned_100     boolean NOT NULL DEFAULT false,
    auto_suspended boolean NOT NULL DEFAULT false,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, month)
);

CREATE INDEX IF NOT EXISTS account_bandwidth_monthly_month_idx
    ON public.account_bandwidth_monthly (month, account_id);

ALTER TABLE public.account_bandwidth_monthly ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.account_bandwidth_monthly FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS account_bandwidth_monthly_scope_isolation ON public.account_bandwidth_monthly;
CREATE POLICY account_bandwidth_monthly_scope_isolation ON public.account_bandwidth_monthly
    FOR ALL
    USING (public.app_account_in_scope(account_id))
    WITH CHECK (public.app_account_in_scope(account_id));

-- 5. Billing integration isolation: bind WHMCS/Blesta to a reseller sandbox, plan whitelist,
--    per-integration max_accounts ceiling, and destroy/reseller guards.
ALTER TABLE billing_integrations
    ADD COLUMN IF NOT EXISTS reseller_id uuid REFERENCES principals(id) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS allowed_plan_ids uuid[],
    ADD COLUMN IF NOT EXISTS allow_resellers boolean NOT NULL DEFAULT true,
    ADD COLUMN IF NOT EXISTS allow_terminate boolean NOT NULL DEFAULT true,
    ADD COLUMN IF NOT EXISTS max_accounts integer NOT NULL DEFAULT 0 CHECK (max_accounts >= 0);

ALTER TABLE billing_integrations
    DROP CONSTRAINT IF EXISTS billing_integrations_name_key;

CREATE UNIQUE INDEX IF NOT EXISTS billing_integrations_admin_name_uq
    ON billing_integrations (name) WHERE reseller_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS billing_integrations_reseller_name_uq
    ON billing_integrations (reseller_id, name) WHERE reseller_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS billing_integrations_reseller_idx
    ON billing_integrations (reseller_id) WHERE reseller_id IS NOT NULL;

CREATE OR REPLACE FUNCTION billing_integrations_reseller_chk() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.reseller_id IS NOT NULL THEN
        IF NOT EXISTS (SELECT 1 FROM principals WHERE id = NEW.reseller_id AND kind = 'reseller') THEN
            RAISE EXCEPTION 'billing_integrations.reseller_id must name a reseller' USING ERRCODE = '23514';
        END IF;
        NEW.allow_resellers := false;
    END IF;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS billing_integrations_reseller_chk ON billing_integrations;
CREATE TRIGGER billing_integrations_reseller_chk
    BEFORE INSERT OR UPDATE OF reseller_id, allow_resellers ON billing_integrations
    FOR EACH ROW EXECUTE FUNCTION billing_integrations_reseller_chk();

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panel_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.account_bandwidth_monthly TO panel_app;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panel_readonly') THEN
        GRANT SELECT ON TABLE public.account_bandwidth_monthly TO panel_readonly;
    END IF;
END $$;
