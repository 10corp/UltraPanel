package paneldb

// The web stack an account chose (ADR-033): its origin web server, Vinyl Cache, Valkey, and
// each site's own Nginx rules. Callers validate values (internal/webstack); the database
// enforces the enums and ranges once more.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/webstack"
)

// VinylPayload, ValkeyPayload and PHPPayload mirror agent.proto's VinylSpec, ValkeySpec
// and PHPSpec (JSON form used in the outbox).
type VinylPayload struct {
	Enabled       bool     `json:"enabled"`
	Preset        string   `json:"preset"` // none, wordpress or drupal11
	TTL           int      `json:"default_ttl_seconds"`
	BypassPaths   []string `json:"bypass_paths"`
	BypassCookies []string `json:"bypass_cookies"`
}

type ValkeyPayload struct {
	Enabled  bool `json:"enabled"`
	MemoryMB int  `json:"max_memory_mb"`
}

type PHPPayload struct {
	MaxChildren              int               `json:"max_children"`
	UploadMB                 int               `json:"max_upload_mb"`
	MemoryLimitMB            int               `json:"memory_limit_mb,omitempty"`
	MaxExecutionTime         int               `json:"max_execution_time,omitempty"`
	MaxInputVars             int               `json:"max_input_vars,omitempty"`
	DisplayErrors            bool              `json:"display_errors,omitempty"`
	Timezone                 string            `json:"timezone,omitempty"`
	AllowURLFopen            bool              `json:"allow_url_fopen"`
	EnableExec               bool              `json:"enable_exec,omitempty"`
	GlobalDirectives         map[string]string `json:"global_directives,omitempty"`
	CLIDirectives            map[string]string `json:"cli_directives,omitempty"`
	PlatformGlobalDirectives map[string]string `json:"platform_global_directives,omitempty"`
	PlatformCLIDirectives    map[string]string `json:"platform_cli_directives,omitempty"`
}

func toPHPPayload(ini webstack.PHPSettings) PHPPayload {
	p := PHPPayload{
		MemoryLimitMB:    ini.MemoryLimitMB,
		MaxExecutionTime: ini.MaxExecutionTime,
		MaxInputVars:     ini.MaxInputVars,
		DisplayErrors:    ini.DisplayErrors,
		Timezone:         ini.Timezone,
		AllowURLFopen:    ini.AllowURLFopen == nil || *ini.AllowURLFopen,
		EnableExec:       ini.EnableExec,
		GlobalDirectives: webstack.MergePHPDirectives(ini.Directives),
	}
	if !p.AllowURLFopen && p.Timezone == "" {
		p.Timezone = "UTC"
	}
	return p
}

// SitePHPConfig summarizes one website's own php.ini overrides inside WebSettings.
type SitePHPConfig struct {
	ID, Name, Docroot, PHPVersion string
	PHPIni                        webstack.PHPSettings
}

// PlatformPHPConfig holds server-wide admin php.ini defaults across Web + CLI and CLI-only scopes.
type PlatformPHPConfig struct {
	GlobalDirectives map[string]string `json:"global_directives,omitempty"`
	CLIDirectives    map[string]string `json:"cli_directives,omitempty"`
}

// Condition is one state a node reported for a resource.
type Condition struct {
	Type    string `json:"type"`
	Status  bool   `json:"status"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

// WebSettings is an account's web stack as its settings page shows it.
type WebSettings struct {
	Username, NodeID, WebServer string
	Vinyl                       VinylPayload
	Valkey                      ValkeyPayload
	ValkeyMaxMB                 int // the plan's limit
	UploadMB                    int
	PlanMemoryMB                int
	PHPIni                      webstack.PHPSettings
	PHPCLI                      webstack.PHPSettings
	PlatformPHP                 PlatformPHPConfig
	SitesPHP                    []SitePHPConfig
	Conditions                  []Condition // what the node last reported for the account
	Desired, Observed           int64
	// Retrying is why the node couldn't apply the newest change of the account or one of its
	// sites yet ("" if it could). It is written for the provider: it may name files.
	Retrying string
}

// Problem is the message of a condition the node reported as not met ("" if none).
func (w WebSettings) Problem(typ string) string {
	for _, c := range w.Conditions {
		if c.Type == typ && !c.Status {
			return c.Message
		}
	}
	return ""
}

// WebSettings returns the web stack settings of an account the scope may see.
func (db *DB) WebSettings(ctx context.Context, sc Scope, accountID string) (WebSettings, error) {
	var w WebSettings
	if !reUUID.MatchString(accountID) {
		return w, ErrNotFound
	}
	var conds, phpINI, phpCLI, platGlobal, platCLI []byte
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			SELECT p.username, a.node_id::text, a.web_server, a.vinyl_enabled, a.vinyl_preset, a.vinyl_ttl_seconds, a.vinyl_bypass_paths,
			       a.vinyl_bypass_cookies, a.valkey_enabled, least(a.valkey_memory_mb, pl.valkey_max_mb), pl.valkey_max_mb, pl.max_upload_mb,
			       pl.memory_mb, a.php_ini, a.php_cli_ini, a.conditions, a.desired_generation, a.observed_generation,
			       coalesce((SELECT o.last_error FROM outbox o WHERE o.delivered_at IS NULL AND o.last_error IS NOT NULL
			                    AND (o.resource_id = a.id OR o.resource_id IN (SELECT d.id FROM domains d WHERE d.account_id = a.id))
			                  ORDER BY o.id DESC LIMIT 1), '')
			  FROM accounts a JOIN plans pl ON pl.id = a.plan_id JOIN principals p ON p.id = a.principal_id
			 WHERE a.id = $1 AND a.deleted_at IS NULL AND `+sc.where("a.id", 2), append([]any{accountID}, sc.args()...)...).
			Scan(&w.Username, &w.NodeID, &w.WebServer, &w.Vinyl.Enabled, &w.Vinyl.Preset, &w.Vinyl.TTL, &w.Vinyl.BypassPaths,
				&w.Vinyl.BypassCookies, &w.Valkey.Enabled, &w.Valkey.MemoryMB, &w.ValkeyMaxMB, &w.UploadMB,
				&w.PlanMemoryMB, &phpINI, &phpCLI, &conds, &w.Desired, &w.Observed, &w.Retrying); err != nil {
			return err
		}
		_ = tx.QueryRow(ctx, `SELECT global_directives, cli_directives FROM platform_php_settings WHERE id = 1`).Scan(&platGlobal, &platCLI)
		sRows, sErr := tx.Query(ctx, `
			SELECT id::text, name, docroot, coalesce(php_version, ''), php_ini
			  FROM domains
			 WHERE account_id = $1 AND kind IN ('primary','addon','subdomain') AND deleted_at IS NULL AND `+sc.where("account_id", 2)+`
			 ORDER BY created_at, name`, append([]any{accountID}, sc.args()...)...)
		if sErr != nil {
			return sErr
		}
		w.SitesPHP, sErr = pgx.CollectRows(sRows, func(r pgx.CollectableRow) (SitePHPConfig, error) {
			var sp SitePHPConfig
			var raw []byte
			if err := r.Scan(&sp.ID, &sp.Name, &sp.Docroot, &sp.PHPVersion, &raw); err != nil {
				return sp, err
			}
			if len(raw) > 0 {
				_ = json.Unmarshal(raw, &sp.PHPIni)
			}
			return sp, nil
		})
		return sErr
	})
	if err == pgx.ErrNoRows {
		return w, ErrNotFound
	}
	if err != nil {
		return w, err
	}
	if len(phpINI) > 0 {
		if err := json.Unmarshal(phpINI, &w.PHPIni); err != nil {
			return w, err
		}
	}
	if len(phpCLI) > 0 {
		if err := json.Unmarshal(phpCLI, &w.PHPCLI); err != nil {
			return w, err
		}
	}
	if len(platGlobal) > 0 {
		_ = json.Unmarshal(platGlobal, &w.PlatformPHP.GlobalDirectives)
	}
	if len(platCLI) > 0 {
		_ = json.Unmarshal(platCLI, &w.PlatformPHP.CLIDirectives)
	}
	return w, json.Unmarshal(conds, &w.Conditions)
}

func (db *DB) saveAccountPHPColumn(ctx context.Context, sc Scope, accountID, column, scopeName string, s webstack.PHPSettings) error {
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if _, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		}
		var planMem int
		if err := tx.QueryRow(ctx, `SELECT pl.memory_mb FROM accounts a JOIN plans pl ON pl.id = a.plan_id WHERE a.id = $1`, accountID).
			Scan(&planMem); err != nil {
			return err
		}
		if err := s.ValidateForScope(scopeName, planMem, sc.IsAll()); err != nil {
			return err
		}
		raw, err := json.Marshal(s)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET `+column+` = $2 WHERE id = $1`, accountID, raw); err != nil {
			return err
		}
		return pushWeb(ctx, tx, accountID)
	})
}

// SetPHPIni updates an account's global Web+CLI php.ini overrides after validating against the plan memory limit.
func (db *DB) SetPHPIni(ctx context.Context, sc Scope, accountID string, s webstack.PHPSettings) error {
	return db.saveAccountPHPColumn(ctx, sc, accountID, "php_ini", webstack.PHPScopeGlobal, s)
}

// SetPHPCLIIni updates an account's CLI-only php-cli.ini overrides.
func (db *DB) SetPHPCLIIni(ctx context.Context, sc Scope, accountID string, s webstack.PHPSettings) error {
	return db.saveAccountPHPColumn(ctx, sc, accountID, "php_cli_ini", webstack.PHPScopeCLI, s)
}

// SetSitePHPIni saves website-specific php.ini overrides on a domain and pushes only that site.
func (db *DB) SetSitePHPIni(ctx context.Context, sc Scope, siteID string, s webstack.PHPSettings) (string, error) {
	if !reUUID.MatchString(siteID) {
		return "", ErrNotFound
	}
	var domainName string
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if err := notFrozen(ctx, tx, sc, "(SELECT account_id FROM domains WHERE id = $1)", siteID); err != nil {
			return err
		}
		var acctID string
		var planMem int
		qerr := tx.QueryRow(ctx, `
			SELECT d.name, d.account_id::text, pl.memory_mb
			  FROM domains d JOIN accounts a ON a.id = d.account_id JOIN plans pl ON pl.id = a.plan_id
			 WHERE d.id = $1 AND d.kind IN ('primary','addon','subdomain') AND d.deleted_at IS NULL
			   AND `+sc.where("d.account_id", 2)+`
			 FOR UPDATE OF d`, append([]any{siteID}, sc.args()...)...).Scan(&domainName, &acctID, &planMem)
		if errors.Is(qerr, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if qerr != nil {
			return qerr
		}
		if err := s.ValidateForScope(webstack.PHPScopeSite, planMem, sc.IsAll()); err != nil {
			return err
		}
		raw, err := json.Marshal(s)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE domains SET php_ini = $2 WHERE id = $1`, siteID, raw); err != nil {
			return err
		}
		return pushSite(ctx, tx, acctID, siteID, false)
	})
	return domainName, err
}

// PlatformPHP returns platform-wide admin php.ini defaults across Web+CLI and CLI-only scopes.
func (db *DB) PlatformPHP(ctx context.Context) (PlatformPHPConfig, error) {
	var cfg PlatformPHPConfig
	var gRaw, cRaw []byte
	err := db.Pool.QueryRow(ctx, `SELECT global_directives, cli_directives FROM platform_php_settings WHERE id = 1`).Scan(&gRaw, &cRaw)
	if errors.Is(err, pgx.ErrNoRows) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	if len(gRaw) > 0 {
		_ = json.Unmarshal(gRaw, &cfg.GlobalDirectives)
	}
	if len(cRaw) > 0 {
		_ = json.Unmarshal(cRaw, &cfg.CLIDirectives)
	}
	return cfg, nil
}

// SetPlatformPHP updates platform-wide php.ini defaults and pushes active accounts across nodes (admin only).
func (db *DB) SetPlatformPHP(ctx context.Context, sc Scope, actorID string, globalDir, cliDir map[string]string) error {
	if !sc.IsAll() {
		return errors.New("platform php.ini defaults require server administrator scope")
	}
	normG, err := webstack.ValidateDirectives(globalDir, webstack.PHPScopeGlobal, 0, true)
	if err != nil {
		return err
	}
	normC, err := webstack.ValidateDirectives(cliDir, webstack.PHPScopeCLI, 0, true)
	if err != nil {
		return err
	}
	if normG == nil {
		normG = map[string]string{}
	}
	if normC == nil {
		normC = map[string]string{}
	}
	gRaw, err := json.Marshal(normG)
	if err != nil {
		return err
	}
	cRaw, err := json.Marshal(normC)
	if err != nil {
		return err
	}
	return db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO platform_php_settings (id, global_directives, cli_directives, updated_at)
			VALUES (1, $1, $2, now())
			ON CONFLICT (id) DO UPDATE SET global_directives = $1, cli_directives = $2, updated_at = now()`,
			gRaw, cRaw); err != nil {
			return err
		}
		if err := auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "ui", Action: "admin.platform_php.updated", TargetKind: "platform_php_settings",
			Details: map[string]any{"scope": "platform", "global_count": len(normG), "cli_count": len(normC)},
		}); err != nil {
			return err
		}
		return pushEveryAccount(ctx, tx)
	})
}

// SetWebServer switches the account's origin web server ("apache" or "nginx").
func (db *DB) SetWebServer(ctx context.Context, sc Scope, accountID, server string) error {
	return db.changeWeb(ctx, sc, accountID, `web_server = $2`, server)
}

// SetVinyl saves the account's full-page cache settings. Turning the cache on when none of the
// account's sites uses it yet turns it on for all of them.
func (db *DB) SetVinyl(ctx context.Context, sc Scope, accountID string, v VinylPayload) error {
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if _, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE domains SET vinyl_enabled = true
			 WHERE $2 AND account_id = $1 AND kind IN ('primary','addon','subdomain') AND deleted_at IS NULL
			   AND NOT (SELECT a.vinyl_enabled FROM accounts a WHERE a.id = $1)
			   AND NOT EXISTS (SELECT 1 FROM domains d WHERE d.account_id = $1 AND d.vinyl_enabled AND d.deleted_at IS NULL)`,
			accountID, v.Enabled); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			UPDATE accounts SET vinyl_enabled = $2, vinyl_preset = $3, vinyl_ttl_seconds = $4,
			       vinyl_bypass_paths = $5, vinyl_bypass_cookies = $6
			 WHERE id = $1`, accountID, v.Enabled, v.Preset, v.TTL, nonNil(v.BypassPaths), nonNil(v.BypassCookies)); err != nil {
			return err
		}
		return pushWeb(ctx, tx, accountID)
	})
}

// SetValkey turns the account's Valkey object cache on or off and sets its memory. ErrPlanLimit: more
// memory than the plan allows.
func (db *DB) SetValkey(ctx context.Context, sc Scope, accountID string, r ValkeyPayload) error {
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if _, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			UPDATE accounts a SET valkey_enabled = $2, valkey_memory_mb = $3
			  FROM plans pl WHERE a.id = $1 AND pl.id = a.plan_id AND $3 <= pl.valkey_max_mb`, accountID, r.Enabled, r.MemoryMB)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrPlanLimit
		}
		return pushWeb(ctx, tx, accountID)
	})
}

// changeWeb updates one account in scope (set's arguments start at $2) and queues it.
func (db *DB) changeWeb(ctx context.Context, sc Scope, accountID, set string, args ...any) error {
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if _, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET `+set+` WHERE id = $1`, append([]any{accountID}, args...)...); err != nil {
			return err
		}
		return pushWeb(ctx, tx, accountID)
	})
}

// pushWeb queues the account and its sites, so that each site's reported state is fresh too.
func pushWeb(ctx context.Context, tx pgx.Tx, accountID string) error {
	if err := pushTenant(ctx, tx, accountID); err != nil {
		return err
	}
	return pushSites(ctx, tx, accountID, false)
}

// SetSiteRules saves a site's own Nginx rules, already validated, and queues the site.
func (db *DB) SetSiteRules(ctx context.Context, sc Scope, id, rules string) (name string, err error) {
	return db.changeSite(ctx, sc, id, `nginx_rules = $5`, rules)
}

// SiteRules is what the rules page needs to know about one site.
type SiteRules struct {
	ID, Name, AccountID, WebServer, Rules string
	PHP                                   bool
	UploadMB                              int
	Problem                               string // why the node refused the rules
	Desired, Observed                     int64
}

func (db *DB) SiteRules(ctx context.Context, sc Scope, id string) (SiteRules, error) {
	r := SiteRules{ID: id}
	if !reUUID.MatchString(id) {
		return r, ErrNotFound
	}
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT d.name, d.account_id::text, coalesce(nullif(d.web_server, ''), a.web_server), d.nginx_rules, d.php_version IS NOT NULL, pl.max_upload_mb,
			       coalesce((SELECT c->>'message' FROM jsonb_array_elements(d.conditions) c
			                  WHERE c->>'type' IN ('Rules', 'Ready') AND c->>'status' = 'false' LIMIT 1), ''),
			       d.desired_generation, d.observed_generation
			  FROM domains d JOIN accounts a ON a.id = d.account_id JOIN plans pl ON pl.id = a.plan_id
			 WHERE d.id = $1 AND d.kind IN ('primary','addon','subdomain') AND d.deleted_at IS NULL AND `+sc.where("d.account_id", 2),
			append([]any{id}, sc.args()...)...).
			Scan(&r.Name, &r.AccountID, &r.WebServer, &r.Rules, &r.PHP, &r.UploadMB, &r.Problem, &r.Desired, &r.Observed)
	})
	if err == pgx.ErrNoRows {
		return r, ErrNotFound
	}
	return r, err
}

// VinylTokenAAD is the context an account's purge token is sealed for.
func VinylTokenAAD(accountID string) []byte { return []byte("account:vinyl-token:" + accountID) }

// VinylToken returns the account's sealed purge token, making one (32 random bytes, as
// hex) the first time. Only the dispatcher opens it.
func (db *DB) VinylToken(ctx context.Context, accountID string, seal func(plaintext, aad []byte) ([]byte, error)) ([]byte, error) {
	const read = `SELECT vinyl_token_enc FROM accounts WHERE id = $1`
	var enc []byte
	err := db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, read, accountID).Scan(&enc); err != nil || enc != nil {
			return err
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return err
		}
		sealed, err := seal([]byte(hex.EncodeToString(raw)), VinylTokenAAD(accountID))
		if err != nil {
			return err
		}
		// Two dispatchers may race: the first one's token stays.
		if _, err := tx.Exec(ctx, `UPDATE accounts SET vinyl_token_enc = $2 WHERE id = $1 AND vinyl_token_enc IS NULL`, accountID, sealed); err != nil {
			return err
		}
		return tx.QueryRow(ctx, read, accountID).Scan(&enc)
	})
	return enc, err
}

// pushEveryAccount queues every account and its sites again, for a migration that gives
// the nodes settings they didn't have.
func pushEveryAccount(ctx context.Context, tx pgx.Tx) error {
	rows, err := tx.Query(ctx, `SELECT id::text FROM accounts WHERE deleted_at IS NULL ORDER BY id`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, id := range ids {
		if err := pushWeb(ctx, tx, id); err != nil {
			return err
		}
	}
	return nil
}
