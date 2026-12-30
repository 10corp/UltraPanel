-- Allow billing integrations (Blesta, FOSSBilling, custom) to provision reseller accounts
-- alongside standard hosting accounts.
ALTER TABLE billing_services
    ALTER COLUMN account_id DROP NOT NULL,
    ADD COLUMN reseller_id uuid UNIQUE REFERENCES principals(id),
    ADD COLUMN terminated_at timestamptz,
    ADD CONSTRAINT billing_services_target_chk CHECK ((account_id IS NOT NULL) <> (reseller_id IS NOT NULL));
