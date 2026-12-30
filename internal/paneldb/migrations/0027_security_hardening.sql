-- 0027_security_hardening.sql: Enforce cross-tenant composite foreign keys on
-- app_deployments and git_repositories so domain_id can never reference another
-- account's domain.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'domains_id_account_id_key'
    ) THEN
        ALTER TABLE domains ADD CONSTRAINT domains_id_account_id_key UNIQUE (id, account_id);
    END IF;
END $$;

ALTER TABLE app_deployments
    DROP CONSTRAINT IF EXISTS app_deployments_domain_id_fkey;

ALTER TABLE app_deployments
    ADD CONSTRAINT app_deployments_domain_account_fkey
    FOREIGN KEY (domain_id, account_id) REFERENCES domains (id, account_id) ON DELETE SET NULL (domain_id);

ALTER TABLE git_repositories
    DROP CONSTRAINT IF EXISTS git_repositories_domain_id_fkey;

ALTER TABLE git_repositories
    ADD CONSTRAINT git_repositories_domain_account_fkey
    FOREIGN KEY (domain_id, account_id) REFERENCES domains (id, account_id) ON DELETE SET NULL (domain_id);
