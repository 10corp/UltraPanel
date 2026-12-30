-- Blueprint v2 stack alignment:
--   * Edge Caddy + Coraza WAF, Vinyl Cache 9.1.1 LTS (replaces Varnish), Valkey 9.0.9 (replaces Redis)
--   * Default loopback origin becomes Nginx (switchable per account and per site to Apache mpm_event)

ALTER TABLE accounts RENAME COLUMN varnish_enabled TO vinyl_enabled;
ALTER TABLE accounts RENAME COLUMN varnish_preset TO vinyl_preset;
ALTER TABLE accounts RENAME COLUMN varnish_ttl_seconds TO vinyl_ttl_seconds;
ALTER TABLE accounts RENAME COLUMN varnish_bypass_paths TO vinyl_bypass_paths;
ALTER TABLE accounts RENAME COLUMN varnish_bypass_cookies TO vinyl_bypass_cookies;
ALTER TABLE accounts RENAME COLUMN varnish_token_enc TO vinyl_token_enc;
-- Re-mint purge tokens under the Vinyl AAD on upgrade; migrate.go re-pushes every account.
UPDATE accounts SET vinyl_token_enc = NULL WHERE vinyl_token_enc IS NOT NULL;
ALTER TABLE accounts RENAME COLUMN redis_enabled TO valkey_enabled;
ALTER TABLE accounts RENAME COLUMN redis_memory_mb TO valkey_memory_mb;

ALTER TABLE accounts
    ALTER COLUMN web_server SET DEFAULT 'nginx',
    ALTER COLUMN valkey_memory_mb SET DEFAULT 128;

ALTER TABLE domains RENAME COLUMN varnish_enabled TO vinyl_enabled;
ALTER TABLE domains
    ADD COLUMN web_server text NOT NULL DEFAULT '' CHECK (web_server IN ('', 'apache', 'nginx'));

ALTER TABLE plans RENAME COLUMN redis_max_mb TO valkey_max_mb;
ALTER TABLE plans
    ALTER COLUMN valkey_max_mb SET DEFAULT 256;

UPDATE feature_sets
   SET features = array_replace(array_replace(features, 'varnish', 'vinyl'), 'redis', 'valkey')
 WHERE 'varnish' = ANY(features) OR 'redis' = ANY(features);

UPDATE api_tokens
   SET scopes = array_replace(array_replace(scopes, 'varnish', 'vinyl'), 'redis', 'valkey')
 WHERE 'varnish' = ANY(scopes) OR 'redis' = ANY(scopes);
