# Runbooks: web nodes

For the web stack of ADR-034 / `02-master-blueprint.md`. Commands run as root on the web node unless noted otherwise.
Start with this when anything is wrong; it changes nothing:

```sh
ultrapanel-check-web
```

## Where things are

| What | Where |
| --- | --- |
| Public Edge: Caddy (+ Coraza WAF + CrowdSec) | ports `80` and `443` (TCP/UDP QUIC), the only public web ports; admin `127.0.0.1:2019` |
| CrowdSec LAPI | `127.0.0.1:8080` (`nftables` bouncer + Caddy HTTP bouncer) |
| Origin Nginx, origin Apache (`mpm_event`) | `127.0.0.1:8081` (default), `127.0.0.1:8082` (per-account/per-site `.htaccess`) |
| Vinyl Cache 9.1.1 LTS (`vinyld`) | `127.0.0.1:6081` (sites), `127.0.0.1:6082` (`vinyladm`), `127.0.0.1:6083` (clearing only, for PHP) |
| Caddy: main config, edge vhosts | `/etc/caddy/Caddyfile`, `/etc/caddy/ultrapanel/global.caddy`, `sites/<domain>.caddy` |
| Nginx: shared files, origin vhosts | `/etc/nginx/ultrapanel/http.conf`, `fastcgi.conf`, `origin/<domain>.conf` |
| Apache: shared files, origin vhosts | `/etc/httpd/ultrapanel/main.conf`, `origin/<domain>.conf` |
| Vinyl Cache: rules, routes, memory | `/etc/vinyl/default.vcl`, `/etc/vinyl/routes.vcl` (holds tokens, `0640 root:vinyl`), `/etc/ultrapanel/vinyl.env`, `/var/lib/vinyl-cache` (`tmpfs`) |
| Control Panel PG 19.0.1 | Unix socket `/run/panel-pg/.s.PGSQL.5432` (`0750 postgres:panel`, `listen_addresses = ''`) |
| Customer Percona MySQL 9.7.4-4 LTS | `/run/mysqld/mysqld.sock` / `127.0.0.1:3306` |
| Tenants' containers | `/etc/containers/systemd/users/<uid>/up-php-fpm-84.container`, `up-valkey.container` |
| Their settings (hold the clearing token) | `/etc/ultrapanel/tenants/<uid>/` |
| Their sockets | `/run/tenants/t<uid>/php-fpm/php84.sock`, `/run/tenants/t<uid>/valkey/valkey.sock` |
| PHP and Valkey files | `/var/lib/ultrapanel/php-fpm/<version>`, `/var/lib/ultrapanel/valkey/current` |
| Certificates | `/etc/ultrapanel/certs/<domain>/` |
| Logs | `/var/log/ultrapanel/web/` (per site access + Coraza WAF JSON), `/var/log/caddy/`, `/var/log/nginx/error.log`, `/var/log/httpd/error_log`, `journalctl -u ultrapanel-agent` |

`panel-agent` owns all of these except `vinyl.env`. It overwrites manual edits; change settings in the panel.

## Set up a new node

1. Build the programs into `deploy/el10` and copy that folder to an empty EL10 server (see [README](../README.md)).
2. Run `./setup.sh` as root. It asks which services to install (`INSTALL_PANEL`, `INSTALL_WEB`, `INSTALL_NGINX`, `INSTALL_APACHE`, `INSTALL_VINYL`, `INSTALL_MALWARE`, `INSTALL_MYSQL`, `INSTALL_MAIL`, `INSTALL_DNS`) and `DEFAULT_WEB_SERVER` (`nginx` default, or `apache`), installs only the chosen stacks, writes `/etc/ultrapanel/setup-services.env`, loads the SELinux module, and opens firewall ports only for enabled roles.
   * Non-interactive example (Nginx-only web node, no Apache/Mail/DNS): `INSTALL_APACHE=no INSTALL_MAIL=no INSTALL_DNS=no DEFAULT_WEB_SERVER=nginx ./setup.sh`
   * With Mail & DNS enabled: `INSTALL_MAIL=yes INSTALL_DNS=yes ./setup.sh`
   * `PHP_VERSIONS="8.3 8.4 8.5"` builds multiple PHP versions.
   * `VALKEY_IMAGE=docker.io/valkey/valkey@sha256:...` pins a specific Valkey OCI digest.
3. Enroll the node as printed at the end, then run `ultrapanel-check-web`.
4. Point a domain's A and AAAA records at the server, add the site, and verify HTTPS once issued (`ULTRAPANEL_ACME_ACCEPT_TOS=true` in `/etc/ultrapanel/agent.env`):

```sh
curl -sI https://example.com/ | head -5
```

Vinyl Cache defaults to an eighth of host RAM (`256M`–`24G`). To adjust it (leaving ~25% RSS headroom above `-s malloc`), edit `/etc/ultrapanel/vinyl.env` and run `systemctl restart vinyl`; Caddy fails over straight to the origin meanwhile.

**Updating PHP or Valkey 9:** move the PHP folder aside (`mv /var/lib/ultrapanel/php-fpm/8.4 /var/lib/ultrapanel/php-fpm/8.4.old`), or pass a new `VALKEY_IMAGE=...`, run `setup.sh` again, then restart the tenant containers. Running containers stay on the old tree until restarted.

## Clear the cache from an application

The panel clears by page, prefix, pattern, Drupal tag or everything (**Web server** page). Applications can do it themselves. PHP's
environment has these:

| Variable | Meaning |
| --- | --- |
| `ULTRAPANEL_PURGE_URL` | where to send it, `http://127.0.0.1:6081`. It works from PHP only, not from outside |
| `ULTRAPANEL_ACCOUNT` | goes into the header `X-UltraPanel-Account` |
| `ULTRAPANEL_PURGE_TOKEN` | goes into the header `X-UltraPanel-Purge`. It is a secret: don't print it or put it in a file that visitors can read |

| Request | Clears |
| --- | --- |
| `PURGE /path?query`, `Host: example.com` | one page |
| `BAN /` with `X-Ban-Url: ^/blog/`, `Host: example.com` | addresses that match |
| `BAN /` with `X-Ban-Tags: node:12 node_list` | pages with one of these tags |
| `BAN /` with neither | everything of the account |

```php
$ch = curl_init(getenv('ULTRAPANEL_PURGE_URL') . '/blog/first-post');
curl_setopt_array($ch, [CURLOPT_CUSTOMREQUEST => 'PURGE', CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 2, CURLOPT_HTTPHEADER => [
    'Host: example.com', 'X-UltraPanel-Account: ' . getenv('ULTRAPANEL_ACCOUNT'), 'X-UltraPanel-Purge: ' . getenv('ULTRAPANEL_PURGE_TOKEN')]]);
curl_exec($ch); // status 200: cleared. 403: wrong account or token. 400: the pattern or tags aren't accepted
```

**Drupal 11:** the modules *purge* and *varnish_purge* can send this (Vinyl Cache speaks the same purge/ban VCL protocol): set the purger to the host and port above, the request method `BAN`,
the header `X-Ban-Tags` to the invalidation's tags, and the two headers above. Drupal must send its tags in `Cache-Tags` (*purge* does, with
its *tags header* submodule). **WordPress:** configure a cache plugin or drop-in to send the two headers above.

## WordPress and Drupal

The files are served from either Nginx (default) or Apache (`mpm_event` with live `.htaccess`): clean addresses work via `FallbackResource` / `try_files` on both, no PHP in upload folders. Sites requiring plugin-managed `.htaccess` rules can switch to Apache per site on the **Sites** page.
Set cache & Valkey settings on the account's **Web server** page.

**WordPress**

* Cache: preset *WordPress*. Signed-in visitors, carts, `wp-admin`, `wp-json` and previews always go to WordPress. Clean addresses need nothing.
* Valkey: turn it on, paste the lines shown on **Web server** into `wp-config.php` above "That's all, stop editing", then install and enable
  the plugin *Redis Object Cache* (communicates with Valkey 9 over RESP via `phpredis`).
* On Nginx, the site's rules page has an example that closes `xmlrpc.php`.

**Drupal 11**

* Document root: the project's `web` folder. Cache: preset *Drupal 11*. It keeps signed-in visitors' and admin pages out of the cache.
* Valkey: turn it on, install and enable the module *redis* (compatible with Valkey 9), then paste the lines shown into `sites/default/settings.php`.
* Leave `$settings['reverse_proxy']` off: PHP already sees the visitor's own address, and HTTPS.
* To clear pages when content changes, see the section above.

Programs can't be started from a site's PHP, so Composer, Drush and WP-CLI run outside the web container.

## When something is wrong

**The panel says "couldn't apply the last change yet".** The node keeps what worked before and tries again. Admins see the reason on the
account's **Web server** page; the agent's log has all of it: `journalctl -u ultrapanel-agent -g error -n 20`.

**Caddy.** `caddy validate --config /etc/caddy/Caddyfile`, then `journalctl -u caddy -n 50` and `/var/log/caddy/caddy.log`. CrowdSec HTTP Bouncer uses `127.0.0.1:8080` and key in `/etc/caddy/caddy.env`.

**Nginx.** `nginx -t` names the file and line. For a file in `/etc/nginx/ultrapanel/` that means a bug in UltraPanel, as a tenant's
rules can't be loaded without passing this test. To serve the others at once: move that file away, `systemctl reload nginx`, then investigate.
The agent writes it again within the hour, or when it restarts.

**Apache.** `httpd -t`, then `/var/log/httpd/error_log`. Runs strictly with `mpm_event` and `mod_rewrite` for per-site `.htaccess` sites.

**Vinyl Cache.** `vinyld -C -f /etc/vinyl/default.vcl` compiles without loading. `vinyladm vcl.list` shows what is loaded; `up_…` names are the agent's.
To go one back: `vinyladm vcl.use up_<older>`; the agent goes to the newest at its next change. `curl -sI` on a site shows `X-Cache: HIT` or `MISS` for cached sites.
Is the site not cached at all? Its page may set a cookie or say `private`; `vinyllog -q 'ReqHeader:Host eq "example.com"'` shows why.

**PHP or Valkey of one tenant** (`t100001` with uid 100001):

```sh
cd /; run() { runuser -u t100001 -- env XDG_RUNTIME_DIR=/run/user/100001 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/100001/bus "$@"; }
run systemctl --user status 'up-*'
run podman logs --tail 50 up-php-fpm-84-100001
run podman logs --tail 50 up-valkey-100001
/usr/libexec/podman/quadlet -dryrun -user   # what systemd makes of a unit file, or why it doesn't
run systemctl --user restart up-php-fpm-84.service
ls -laZ /run/tenants/t100001/php-fpm/
```

502 or 503 from one site only: its PHP isn't running or has used all its processes (`max_children` in the log). More processes are a
setting of the plan. Killed over and over: its memory limit is too small, see `journalctl -k -g oom`.

**The agent doesn't start: `unexpected end of JSON input`.** One of its state files is damaged, for example by a full disk or an older version
and a power cut. Sites stay up. Move the damaged files away and start it. The master doesn't notice by itself, so save the web server setting of every account of
this node once on its **Web server** page, which sends the account and its sites again. Until all are sent, cached sites of the others may answer 404,
and the agent's log says which site it has no record of:

```sh
cd /var/lib/ultrapanel/agent && find . -name '*.json' -size 0 -print -exec mv {} {}.damaged \;
systemctl restart ultrapanel-agent
```

**SELinux.** Never turn it off: it is one of the walls between tenants. Find what was refused:

```sh
ausearch -m AVC,USER_AVC -ts recent | tail -20
```

* `httpd_t` and `container_file_t`: a home without its label. Run `restorecon -RF /srv/tenants/<uid>` and restart the agent, which sets the tenant's own categories again.
* `httpd_t` and a port: `semanage port -l -C` must list 8081 and 8082 as `ultrapanel_origin_port_t`, and 6081–6083 as `ultrapanel_cache_port_t`. `setup.sh` sets them.
* `container_t` on both sides with different `c…` numbers: a container tried another tenant's file. That is the wall doing its job; find out why it tried.
* Module missing (`semodule -l | grep ultrapanel_web`): run `setup.sh` again.

**A site answers 403 from the firewall** since Coraza WAF was enabled: `/var/log/ultrapanel/web/<domain>.firewall.log` names the OWASP CRS rule ID in JSON. Set the firewall to *Log only*, or
leave that rule ID out on the Sites page. Repeated blocks feed CrowdSec (`cscli decisions list`).
