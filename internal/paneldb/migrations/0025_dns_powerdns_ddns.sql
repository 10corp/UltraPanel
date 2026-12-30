-- PowerDNS (gpgsql + REST API), Record Comments, TLSA, and Tenant-Isolated Dynamic DNS (DDNS)

ALTER TABLE dns_zones
    ADD COLUMN IF NOT EXISTS engine text NOT NULL DEFAULT 'powerdns'
        CHECK (engine IN ('powerdns', 'bind9'));

ALTER TABLE dns_records
    ADD COLUMN IF NOT EXISTS comment text NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS dns_ddns_tokens (
    id              uuid PRIMARY KEY DEFAULT uuidv7(),
    account_id      uuid NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    zone_id         uuid NOT NULL REFERENCES dns_zones(id) ON DELETE CASCADE,
    hostname        text NOT NULL,
    record_type     text NOT NULL CHECK (record_type IN ('A', 'AAAA')),
    token_hash      text NOT NULL UNIQUE,
    token_prefix    text NOT NULL,
    last_ip         text NOT NULL DEFAULT '',
    last_updated_at timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (zone_id, hostname, record_type)
);
CREATE INDEX IF NOT EXISTS dns_ddns_tokens_acct_idx ON dns_ddns_tokens (account_id, zone_id);
