-- Track who suspended an individual site so customers/resellers cannot lift higher-authority suspensions.
ALTER TABLE domains
    ADD COLUMN IF NOT EXISTS suspended_by text CHECK (suspended_by IN ('provider', 'reseller', 'customer'));
UPDATE domains SET suspended_by = 'provider' WHERE suspended = true AND suspended_by IS NULL;
