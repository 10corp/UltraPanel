# UltraPanel User Guide (`/my`)

This guide covers end-user hosting management in the Customer Control Panel (`/my`), equivalent to cPanel. Features visible in your sidebar depend on your assigned Plan / Feature Access List and server profile.

---

## 1. Sign-In, Passkeys, 2FA & API Tokens (`/my/security`, `/my/api-docs`)

- **Passkeys & TOTP 2FA:** Under **Sign-in & security** (`/my/security`), register up to 10 WebAuthn passkeys (hardware security keys or device biometrics) or enable TOTP authenticator 2FA. Sensitive changes (disabling password sign-in, resetting credentials, creating tokens, or disabling 2FA) require a recent sign-in within the last 15 minutes.
- **API Tokens & OpenAPI:** Create scoped bearer tokens under **Sign-in & security** and inspect `/my/api-docs` to automate sites, databases, DNS, and cron jobs via `/api/v1` with `Authorization: Bearer <token>`.

---

## 2. Websites, Origin Engine & Cache (`/my/sites`, `/my/web`, `/my/web/configs`)

1. Open **Sites & SSL** (`/my/sites`) and enter your domain (optionally include `www` alias, PHP version `7.4`–`8.6+` or static, origin web server, and HSTS).
2. Each tenant runs inside an isolated rootless **Podman** PHP-FPM container with **Valkey 9** over Unix sockets and **XFS** project disk quotas behind **Caddy** edge TLS + **Coraza WAF** + **Vinyl Cache 9.1**.
3. Under **Web server & cache** (`/my/web`):
   - Switch origin server per site between **Nginx** (high concurrency) and **Apache `mpm_event`** (for live `.htaccess` rules).
   - Enable or purge **Vinyl Cache** (including WordPress and Drupal presets, tag/prefix/URL purges) or toggle per-tenant **Valkey** object caching.
4. Under **Web configs** (`/my/web/configs`), manage custom validated Nginx/vhost snippets, error pages, or roll back previous config revisions.
5. Per-site settings under `/my/sites/{id}/ssl` also let you configure **Redirects (301)**, temporary **Preview subdomains**, **Coraza WAF** paranoia levels/exclusions, blocked User-Agents, and **HTTP Basic Auth** directory locks.

---

## 3. SSL/TLS & AutoSSL (`/my/ssl`, `/my/sites/{id}/ssl`)

Every new domain automatically queues Let's Encrypt **AutoSSL** (`HTTP-01`) while immediately serving a placeholder certificate so HTTPS never breaks during DNS propagation.

- **Overview (`/my/ssl`):** Inspect every domain's badge (`Active`, `Pending DNS`, `Failed`, `Custom`, `Excluded`), certificate issuer, SAN list, expiry timestamp, and last error.
- **DNS Pre-Flight Safety:** Before requesting a certificate from Let's Encrypt, UltraPanel verifies DNS points to your server (`HTTP-01`) or checks your active DNS zone/provider for wildcards (`DNS-01`). If DNS is not ready, status stays `Pending DNS` and retries with exponential backoff.
- **Actions:** Click **Run AutoSSL Now** to re-check immediately, or **Exclude / Include** to pause automated issuance on a domain.
- **Wildcard SSL (`DNS-01`):** Open **Sites & SSL → Manage** (`/my/sites/{id}/ssl`) and issue wildcard certificates (`*.yourdomain.com`) via your active DNS provider (Local PowerDNS or Cloudflare / Route 53 / DigitalOcean / Hetzner / Linode / Vultr / RFC 2136 / External PowerDNS).
- **HTTPS Protocol Controls:** Toggle **Force HTTPS (301)**, **HSTS (`Strict-Transport-Security`)**, and minimum TLS version (`1.2` or `1.3`).
- **Custom / EV Certificates & CSRs:**
  - Generate an **ECDSA P-256**, **RSA 2048**, or **RSA 4096** CSR (private key encrypted at rest inside UltraPanel).
  - Paste a fullchain/certificate PEM, optional separate **CA Bundle PEM**, and private key (leave blank to auto-pair with a pending CSR). Private keys are never displayed again once saved.
  - Click **Revert to AutoSSL** anytime to remove a custom certificate and resume automated Let's Encrypt renewals.

---

## 4. WordPress, Curated Apps, Node.js & Git (`/my/wordpress`, `/my/apps`, `/my/git`)

- **WordPress Manager (`/my/wordpress`):** One-click WordPress installs, WP-CLI updates (core/plugins/themes), staging clone creation, vulnerability/CVE alerts, debug/maintenance toggles, and one-click WP Admin SSO login.
- **Apps & Runtimes (`/my/apps`):**
  - Curated PHP web apps (`wordpress`, `drupal`, `joomla`, `laravel`, `nextcloud`, `matomo`, `moodle`, `flarum`, `mediawiki`, `dokuwiki`, `opencart`, `prestashop`, `phpbb`, `ojs`, `sofawiki`, `tinyfilemanager`, `tinyphotogallery`).
  - **Node.js Runtime** (`20`, `22`, `24`): launches a rootless Podman Quadlet container bound to `127.0.0.1:<port>` with systemd CPU/RAM/task caps and Caddy reverse-proxy integration.
- **Git Deploy (`/my/git`):** Connect Git repositories (`branch`, target docroot inside your home folder) and trigger deployments manually or via signed webhook URLs.

---

## 5. Files, SFTP/SSH & Web Terminal (`/my/files`, `/my/sftp`, `/my/terminal`)

- **File Manager (`/my/files`):** Browse, edit, upload, download, extract/compress archives, rename, delete, and adjust file permissions inside your confined tenant directory.
- **SFTP & SSH (`/my/sftp`):** Manage SSH public keys and confined tenant SFTP/SSH access.
- **Web Terminal (`/my/terminal`):** Run interactive shell commands strictly inside your unprivileged tenant sandbox.

---

## 6. Databases & phpMyAdmin (`/my/databases`)

- Create **Percona MySQL 9.7** databases and users (`<tenant_uid>_*` prefix enforced, `utf8mb4`).
- Assign granular database privileges and allowlisted remote MySQL host IPs (when enabled).
- Launch **phpMyAdmin** via one-click single sign-on directly from `/my/databases`.

---

## 7. Email Accounts, Deliverability & Import (`/my/mail`)

- Enable email on any domain, create mailboxes and aliases/forwarders/autoresponders, and open **Roundcube Webmail** via one-click time-limited SSO tokens.
- View and auto-configure **SPF**, **DKIM**, **DMARC**, and **MX** records; build **Sieve** filter rules; check delivery logs; and run TLS-verified **IMAP Sync** imports from external mailboxes.

---

## 8. DNS Zones & Multi-Provider DNS (`/my/dns`, `/my/dns/providers`)

- **DNS Zone Editor (`/my/dns`):** Add/edit `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `SRV`, `CAA`, `TLSA`, and `NS` records, **Cloudflare-style Import & Export** (BIND `.zone`/`.txt`, CSV, and Cloudflare API v4 / PowerDNS JSON with `Merge new records (skip duplicates)` or `Replace entire zone`, handling Cloudflare `TTL=1`), **Dynamic DNS (DDNS)** tokens, and **DNSSEC** info.
- **Per-Site DNS Providers (`/my/dns/providers`):** Inherit the server/admin default (Local PowerDNS by default) or attach per-account/per-site external providers (Cloudflare, AWS Route 53, DigitalOcean, Hetzner, Linode, Vultr, RFC 2136, External PowerDNS).

---

## 9. Cron Jobs, Backups & Malware Scans (`/my/cron`, `/my/backups`, `/my/malware`)

- **Cron Jobs (`/my/cron`):** Schedule standard 5-field cron tasks and inspect execution output.
- **Backups (`/my/backups`):** Browse encrypted **restic** backup snapshots, restore files or databases to your own account cleanly inside your quota, and (when enabled on your plan) connect your own S3, SFTP, Google Drive, or OneDrive storage destinations.
- **Malware & Scans (`/my/malware`):** Run on-demand ClamAV/YARA scans against your docroot and review or manage quarantined files.
