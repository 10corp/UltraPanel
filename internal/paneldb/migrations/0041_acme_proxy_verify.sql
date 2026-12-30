-- 0041_acme_proxy_verify.sql: Per-site ACME HTTP-01 IP pre-check toggle ($verify_ip = false support for proxied/internal setups).

ALTER TABLE public.domains
    ADD COLUMN IF NOT EXISTS acme_verify_ip boolean NOT NULL DEFAULT true;
