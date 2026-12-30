package paneldb

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/appinstall"
	"github.com/10corp/ultrapanel/internal/dnszone"
	"github.com/10corp/ultrapanel/internal/webstack"
	"github.com/10corp/ultrapanel/internal/wp"
)

func dnsAAD(name string) []byte { return []byte("ultrapanel:dnscluster:" + name) }

// ───────────────────────────── Domain Redirects, Preview Alias & App Port

func (db *DB) SetSiteRedirect(ctx context.Context, sc Scope, id, redirectURL, actorID string) (string, error) {
	u := strings.TrimSpace(redirectURL)
	if u != "" && !webstack.ValidRedirect(u) {
		return "", errors.New("redirect target must be an https:// URL with no spaces or scripts")
	}
	var name string
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var cerr error
		name, _, cerr = changeSite(ctx, tx, sc, id, `redirect_to = NULLIF($5, '')`, u)
		if cerr != nil {
			return cerr
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "site.redirect.update", TargetKind: "domain", TargetID: id,
			Details: map[string]string{"redirect_to": u},
		})
	})
	return name, err
}

func (db *DB) AddSitePreviewAlias(ctx context.Context, sc Scope, domainID, previewBase, actorID string) (string, error) {
	var alias string
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		acctID, name, _, err := db.resolveDomainAccount(ctx, tx, sc, domainID)
		if err != nil {
			return err
		}
		cand, err := wp.BuildPreviewSubdomain(name, previewBase)
		if err != nil {
			return err
		}
		alias = cand
		if _, err := tx.Exec(ctx, `
			INSERT INTO domains (account_id, name, kind, parent_domain_id, docroot, unix_uid)
			VALUES ($1, $2, 'alias', $3, (SELECT docroot FROM domains WHERE id = $3), NULL)
			ON CONFLICT (name) DO NOTHING`, acctID, alias, domainID); err != nil {
			return mapConflict(err)
		}
		if err := pushSite(ctx, tx, acctID, domainID, false); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "site.preview_alias.add", TargetKind: "domain", TargetID: domainID,
			Details: map[string]string{"alias": alias},
		})
	})
	return alias, err
}

func (db *DB) SetSiteAppPort(ctx context.Context, sc Scope, id string, port int, actorID string) (string, error) {
	if port != 0 && (port < 1024 || port > 65535) {
		return "", errors.New("app_port must be 0 or 1024..65535")
	}
	var name string
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var cerr error
		name, _, cerr = changeSite(ctx, tx, sc, id, `app_port = $5`, port)
		if cerr != nil {
			return cerr
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "site.app_port.update", TargetKind: "domain", TargetID: id,
			Details: map[string]int{"app_port": port},
		})
	})
	return name, err
}

func (db *DB) SetMailDomainSpamScores(ctx context.Context, sc Scope, id string, subjectScore, rejectScore float64, actorID string) error {
	if subjectScore < 1 || subjectScore > 30 || rejectScore < subjectScore || rejectScore > 50 {
		return errors.New("spam thresholds must satisfy 1 <= subject_score <= reject_score <= 50")
	}
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var name, nodeID string
		var maxH int
		var selector, relayUser, relayHash string
		var suspended bool
		err := tx.QueryRow(ctx, `
			UPDATE mail_domains m SET spam_subject_score = $1, spam_reject_score = $2,
			       desired_generation = desired_generation + 1
			  FROM domains d, accounts a
			 WHERE m.id = $3 AND m.domain_id = d.id AND a.id = m.account_id
			   AND m.deleted_at IS NULL AND `+sc.where("m.account_id", 4)+`
			RETURNING d.name, m.mail_node_id::text, m.dkim_selector, a.status = 'suspended'`,
			append([]any{subjectScore, rejectScore, id}, sc.args()...)...).
			Scan(&name, &nodeID, &selector, &suspended)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, _ = relayUser, relayHash
		if err := Enqueue(ctx, tx, Change{Kind: KindMailDomain, ID: id, NodeID: nodeID, Payload: MailDomainPayload{
			Domain: name, DKIMSelector: selector, MaxHourlyEmail: maxH, Suspended: suspended,
			SpamSubjectScore: subjectScore, SpamRejectScore: rejectScore,
		}}, 1); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "mail.spam_scores.update", TargetKind: "mail_domain", TargetID: id,
			Details: map[string]float64{"subject": subjectScore, "reject": rejectScore},
		})
	})
}

// ───────────────────────────── 1-Click Apps & Node.js / Python / Ruby Runtimes

type AppDeployment struct {
	ID             string    `json:"id"`
	AccountID      string    `json:"account_id"`
	AccountName    string    `json:"account_name"`
	NodeID         string    `json:"node_id"`
	UID            int       `json:"uid"`
	DomainID       string    `json:"domain_id,omitempty"`
	Domain         string    `json:"domain,omitempty"`
	Kind           string    `json:"kind"` // cms | nodejs | python | ruby
	AppSlug        string    `json:"app_slug"`
	Name           string    `json:"name"`
	RuntimeVersion string    `json:"runtime_version"`
	Docroot        string    `json:"docroot"`
	Port           int       `json:"port"`
	StartupCmd     string    `json:"startup_cmd"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
}

func (db *DB) ListAppDeployments(ctx context.Context, sc Scope) ([]AppDeployment, error) {
	var out []AppDeployment
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT d.id::text, d.account_id::text, p.username, a.node_id::text, coalesce(dom.unix_uid, a.unix_uid),
			       coalesce(d.domain_id::text, ''), coalesce(dom.name, ''),
			       d.kind, d.app_slug, d.name, d.runtime_version, d.docroot, d.port, d.startup_cmd, d.status, d.created_at
			  FROM app_deployments d
			  JOIN accounts a ON a.id = d.account_id
			  JOIN principals p ON p.id = a.principal_id
			  LEFT JOIN domains dom ON dom.id = d.domain_id
			 WHERE a.deleted_at IS NULL AND `+sc.where("d.account_id", 1)+`
			 ORDER BY d.created_at DESC`, sc.args()...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (AppDeployment, error) {
			var x AppDeployment
			return x, r.Scan(&x.ID, &x.AccountID, &x.AccountName, &x.NodeID, &x.UID, &x.DomainID, &x.Domain,
				&x.Kind, &x.AppSlug, &x.Name, &x.RuntimeVersion, &x.Docroot, &x.Port, &x.StartupCmd, &x.Status, &x.CreatedAt)
		})
		return err
	})
	return out, err
}

func (db *DB) CreateAppDeployment(ctx context.Context, sc Scope, app AppDeployment, actorID string) (AppDeployment, error) {
	if !reUUID.MatchString(app.AccountID) {
		return app, ErrNotFound
	}
	if !webstack.ValidDocroot(app.Docroot) {
		return app, errors.New("appinstall: invalid docroot")
	}
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if err := notFrozen(ctx, tx, sc, "$1", app.AccountID); err != nil {
			return err
		}
		var nodeID string
		var uid int
		if err := tx.QueryRow(ctx, `
			SELECT a.node_id::text, a.unix_uid FROM accounts a
			 WHERE a.id = $1 AND a.deleted_at IS NULL AND `+sc.where("a.id", 2),
			append([]any{app.AccountID}, sc.args()...)...).Scan(&nodeID, &uid); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if app.DomainID != "" {
			if !reUUID.MatchString(app.DomainID) {
				return ErrNotFound
			}
			var domUID int
			if err := tx.QueryRow(ctx, `SELECT coalesce(unix_uid, $3) FROM domains WHERE id = $1 AND account_id = $2 AND deleted_at IS NULL`,
				app.DomainID, app.AccountID, uid).Scan(&domUID); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
			uid = domUID
		}
		if app.Kind == "cms" {
			spec, ok := appinstall.LookupApp(app.AppSlug)
			if !ok {
				return fmt.Errorf("appinstall: unknown app slug %q", app.AppSlug)
			}
			if app.Name == "" {
				app.Name = spec.Name
			}
			if app.RuntimeVersion == "" {
				app.RuntimeVersion = spec.Version
			}
		} else {
			// Serialize node-wide loopback port checks/allocation inside this transaction.
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, nodeID); err != nil {
				return err
			}
			prows, err := tx.Query(ctx, `SELECT port FROM public.node_used_app_ports($1::uuid)`, nodeID)
			if err != nil {
				return err
			}
			usedPorts, err := pgx.CollectRows(prows, pgx.RowTo[int])
			if err != nil {
				return err
			}
			if app.Port == 0 {
				picked := 0
				for cand := 3000; cand <= 65000; cand++ {
					if webstack.ValidAppPort(uint32(cand)) && !slices.Contains(usedPorts, cand) {
						picked = cand
						break
					}
				}
				if picked == 0 {
					return errors.New("appinstall: no free loopback port available on this node")
				}
				app.Port = picked
			} else if slices.Contains(usedPorts, app.Port) {
				return fmt.Errorf("%w: port %d is already in use on this node", ErrConflict, app.Port)
			}

			rt := appinstall.RuntimeApp{
				UID: uint32(uid), Name: app.Name, Runtime: app.Kind, Version: app.RuntimeVersion,
				Docroot: app.Docroot, Port: app.Port, StartupCmd: app.StartupCmd,
			}
			if err := rt.Validate(); err != nil {
				return err
			}
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO app_deployments (account_id, domain_id, kind, app_slug, name, runtime_version, docroot, port, startup_cmd)
			VALUES ($1, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8, $9)
			RETURNING id::text, status, created_at`,
			app.AccountID, app.DomainID, app.Kind, app.AppSlug, app.Name, app.RuntimeVersion, app.Docroot, app.Port, app.StartupCmd).
			Scan(&app.ID, &app.Status, &app.CreatedAt); err != nil {
			return mapConflict(err)
		}
		app.NodeID, app.UID = nodeID, uid
		if app.DomainID != "" && app.Port >= 1024 {
			if _, err := tx.Exec(ctx, `UPDATE domains SET app_port = $2 WHERE id = $1 AND account_id = $3`, app.DomainID, app.Port, app.AccountID); err != nil {
				return err
			}
			if err := pushSite(ctx, tx, app.AccountID, app.DomainID, false); err != nil {
				return err
			}
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "app.created", TargetKind: "account", TargetID: app.AccountID,
			Details: map[string]any{"kind": app.Kind, "name": app.Name, "port": app.Port},
		})
	})
	return app, err
}

func (db *DB) GetAppDeployment(ctx context.Context, sc Scope, id string) (AppDeployment, error) {
	var x AppDeployment
	if !reUUID.MatchString(id) {
		return x, ErrNotFound
	}
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT d.id::text, d.account_id::text, p.username, a.node_id::text, coalesce(dom.unix_uid, a.unix_uid),
			       coalesce(d.domain_id::text, ''), coalesce(dom.name, ''),
			       d.kind, d.app_slug, d.name, d.runtime_version, d.docroot, d.port, d.startup_cmd, d.status, d.created_at
			  FROM app_deployments d
			  JOIN accounts a ON a.id = d.account_id
			  JOIN principals p ON p.id = a.principal_id
			  LEFT JOIN domains dom ON dom.id = d.domain_id
			 WHERE d.id = $1 AND a.deleted_at IS NULL AND `+sc.where("d.account_id", 2),
			append([]any{id}, sc.args()...)...).
			Scan(&x.ID, &x.AccountID, &x.AccountName, &x.NodeID, &x.UID, &x.DomainID, &x.Domain,
				&x.Kind, &x.AppSlug, &x.Name, &x.RuntimeVersion, &x.Docroot, &x.Port, &x.StartupCmd, &x.Status, &x.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return x, err
}

func (db *DB) SetAppDeploymentStatus(ctx context.Context, sc Scope, id, status, actorID string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	if status != "active" && status != "stopped" && status != "failed" {
		return errors.New("appinstall: invalid app status")
	}
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var acctID, name string
		err := tx.QueryRow(ctx, `
			UPDATE app_deployments d SET status = $2
			  FROM accounts a
			 WHERE d.id = $1 AND a.id = d.account_id AND a.deleted_at IS NULL AND `+sc.where("d.account_id", 3)+`
			RETURNING d.account_id::text, d.name`,
			append([]any{id, status}, sc.args()...)...).Scan(&acctID, &name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "app.status_" + status, TargetKind: "app", TargetID: id,
			Details: map[string]any{"account_id": acctID, "name": name, "status": status},
		})
	})
}

func (db *DB) UpsertScannedAppDeployment(ctx context.Context, sc Scope, app AppDeployment, actorID string) (AppDeployment, bool, error) {
	if !reUUID.MatchString(app.AccountID) {
		return app, false, ErrNotFound
	}
	if !webstack.ValidDocroot(app.Docroot) {
		return app, false, errors.New("appinstall: invalid docroot")
	}
	var inserted bool
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var nodeID string
		var uid int
		if err := tx.QueryRow(ctx, `
			SELECT a.node_id::text, a.unix_uid FROM accounts a
			 WHERE a.id = $1 AND a.deleted_at IS NULL AND `+sc.where("a.id", 2),
			append([]any{app.AccountID}, sc.args()...)...).Scan(&nodeID, &uid); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if app.DomainID != "" {
			if !reUUID.MatchString(app.DomainID) {
				return ErrNotFound
			}
			var domUID int
			if err := tx.QueryRow(ctx, `
				SELECT coalesce(unix_uid, $3) FROM domains
				 WHERE id = $1 AND account_id = $2 AND deleted_at IS NULL`,
				app.DomainID, app.AccountID, uid).Scan(&domUID); err == nil {
				uid = domUID
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		} else {
			if app.UID > 0 {
				var domID string
				var domUID int
				if err := tx.QueryRow(ctx, `
					SELECT id::text, coalesce(unix_uid, $3) FROM domains
					 WHERE account_id = $1 AND deleted_at IS NULL AND kind IN ('primary', 'addon')
					   AND unix_uid = $2
					 LIMIT 1`,
					app.AccountID, app.UID, uid).Scan(&domID, &domUID); err == nil {
					app.DomainID, uid = domID, domUID
				}
			}
			if app.DomainID == "" {
				var domID string
				var domUID int
				if err := tx.QueryRow(ctx, `
					SELECT id::text, coalesce(unix_uid, $3) FROM domains
					 WHERE account_id = $1 AND deleted_at IS NULL AND kind IN ('primary', 'addon')
					   AND ($2 = docroot OR $2 LIKE docroot || '/%')
					 ORDER BY length(docroot) DESC LIMIT 1`,
					app.AccountID, app.Docroot, uid).Scan(&domID, &domUID); err == nil {
					app.DomainID, uid = domID, domUID
				}
			}
		}
		var existingID string
		err := tx.QueryRow(ctx, `
			SELECT id::text FROM app_deployments
			 WHERE account_id = $1 AND app_slug = $2 AND docroot = $3
			   AND ($4 = '' OR domain_id = $4::uuid OR domain_id IS NULL)
			 LIMIT 1`, app.AccountID, app.AppSlug, app.Docroot, app.DomainID).Scan(&existingID)
		if err == nil && existingID != "" {
			if app.RuntimeVersion != "" {
				_, _ = tx.Exec(ctx, `UPDATE app_deployments SET runtime_version = $2 WHERE id = $1`, existingID, app.RuntimeVersion)
			}
			app.ID, app.NodeID, app.UID = existingID, nodeID, uid
			return nil
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO app_deployments (account_id, domain_id, kind, app_slug, name, runtime_version, docroot, port, startup_cmd)
			VALUES ($1, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, 0, '')
			RETURNING id::text, status, created_at`,
			app.AccountID, app.DomainID, app.Kind, app.AppSlug, app.Name, app.RuntimeVersion, app.Docroot).
			Scan(&app.ID, &app.Status, &app.CreatedAt); err != nil {
			return err
		}
		app.NodeID, app.UID = nodeID, uid
		inserted = true
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "app.discovered", TargetKind: "account", TargetID: app.AccountID,
			Details: map[string]any{"slug": app.AppSlug, "docroot": app.Docroot, "version": app.RuntimeVersion},
		})
	})
	return app, inserted, err
}

func (db *DB) DeleteAppDeployment(ctx context.Context, sc Scope, id, actorID string) (AppDeployment, error) {
	var app AppDeployment
	if !reUUID.MatchString(id) {
		return app, ErrNotFound
	}
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			DELETE FROM app_deployments d USING accounts a
			 WHERE d.id = $1 AND a.id = d.account_id AND `+sc.where("d.account_id", 2)+`
			RETURNING d.id::text, d.account_id::text, a.node_id::text,
			          coalesce((SELECT dom.unix_uid FROM domains dom WHERE dom.id = d.domain_id), a.unix_uid),
			          coalesce(d.domain_id::text, ''),
			          d.kind, d.app_slug, d.name, d.runtime_version, d.docroot, d.port`,
			append([]any{id}, sc.args()...)...).
			Scan(&app.ID, &app.AccountID, &app.NodeID, &app.UID, &app.DomainID, &app.Kind, &app.AppSlug, &app.Name, &app.RuntimeVersion, &app.Docroot, &app.Port)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if app.DomainID != "" && app.Port > 0 {
			_, _ = tx.Exec(ctx, `UPDATE domains SET app_port = 0 WHERE id = $1 AND account_id = $3 AND app_port = $2`, app.DomainID, app.Port, app.AccountID)
			_ = pushSite(ctx, tx, app.AccountID, app.DomainID, false)
		}
		return auditTx(ctx, tx, AuditEntry{ActorID: actorID, Via: "api", Action: "app.deleted", TargetKind: "app", TargetID: id})
	})
	return app, err
}

// ───────────────────────────── Git Repositories & Push Webhooks

type GitRepository struct {
	ID             string     `json:"id"`
	AccountID      string     `json:"account_id"`
	AccountName    string     `json:"account_name"`
	NodeID         string     `json:"node_id"`
	UID            int        `json:"uid"`
	DomainID       string     `json:"domain_id,omitempty"`
	Domain         string     `json:"domain,omitempty"`
	Name           string     `json:"name"`
	RepoURL        string     `json:"repo_url"`
	Branch         string     `json:"branch"`
	DeployDir      string     `json:"deploy_dir"`
	DeployMode     string     `json:"deploy_mode"` // manual | auto
	WebhookSecret  string     `json:"webhook_secret,omitempty"`
	LastCommit     string     `json:"last_commit,omitempty"`
	LastStatus     string     `json:"last_status,omitempty"`
	LastDeployedAt *time.Time `json:"last_deployed_at,omitempty"`
}

func hashWebhookToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func (db *DB) ListGitRepos(ctx context.Context, sc Scope) ([]GitRepository, error) {
	var out []GitRepository
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT g.id::text, g.account_id::text, p.username, a.node_id::text, coalesce(d.unix_uid, a.unix_uid),
			       coalesce(g.domain_id::text, ''), coalesce(d.name, ''),
			       g.name, g.repo_url, g.branch, g.deploy_dir, g.deploy_mode, g.last_commit, g.last_status, g.last_deployed_at
			  FROM git_repositories g
			  JOIN accounts a ON a.id = g.account_id
			  JOIN principals p ON p.id = a.principal_id
			  LEFT JOIN domains d ON d.id = g.domain_id
			 WHERE a.deleted_at IS NULL AND `+sc.where("g.account_id", 1)+`
			 ORDER BY g.created_at DESC`, sc.args()...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (GitRepository, error) {
			var x GitRepository
			return x, r.Scan(&x.ID, &x.AccountID, &x.AccountName, &x.NodeID, &x.UID, &x.DomainID, &x.Domain,
				&x.Name, &x.RepoURL, &x.Branch, &x.DeployDir, &x.DeployMode, &x.LastCommit, &x.LastStatus, &x.LastDeployedAt)
		})
		return err
	})
	return out, err
}

func (db *DB) GitRepoByID(ctx context.Context, sc Scope, id string) (GitRepository, error) {
	var x GitRepository
	if !reUUID.MatchString(id) {
		return x, ErrNotFound
	}
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT g.id::text, g.account_id::text, p.username, a.node_id::text, coalesce(d.unix_uid, a.unix_uid),
			       coalesce(g.domain_id::text, ''), coalesce(d.name, ''),
			       g.name, g.repo_url, g.branch, g.deploy_dir, g.deploy_mode, g.last_commit, g.last_status, g.last_deployed_at
			  FROM git_repositories g
			  JOIN accounts a ON a.id = g.account_id
			  JOIN principals p ON p.id = a.principal_id
			  LEFT JOIN domains d ON d.id = g.domain_id
			 WHERE g.id = $1 AND a.deleted_at IS NULL AND `+sc.where("g.account_id", 2),
			append([]any{id}, sc.args()...)...).
			Scan(&x.ID, &x.AccountID, &x.AccountName, &x.NodeID, &x.UID, &x.DomainID, &x.Domain,
				&x.Name, &x.RepoURL, &x.Branch, &x.DeployDir, &x.DeployMode, &x.LastCommit, &x.LastStatus, &x.LastDeployedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return x, err
}

func (db *DB) CreateGitRepo(ctx context.Context, sc Scope, g GitRepository, actorID string) (GitRepository, error) {
	if !reUUID.MatchString(g.AccountID) {
		return g, ErrNotFound
	}
	var rb [24]byte
	_, _ = rand.Read(rb[:])
	secret := hex.EncodeToString(rb[:])
	if g.Branch == "" {
		g.Branch = "main"
	}
	if g.DeployMode != "auto" {
		g.DeployMode = "manual"
	}
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var nodeID string
		var uid int
		if err := tx.QueryRow(ctx, `
			SELECT node_id::text, unix_uid FROM accounts WHERE id = $1 AND deleted_at IS NULL AND `+sc.where("id", 2),
			append([]any{g.AccountID}, sc.args()...)...).Scan(&nodeID, &uid); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if g.DomainID != "" {
			if !reUUID.MatchString(g.DomainID) {
				return ErrNotFound
			}
			var domUID int
			if err := tx.QueryRow(ctx, `SELECT coalesce(unix_uid, $3) FROM domains WHERE id = $1 AND account_id = $2 AND deleted_at IS NULL`,
				g.DomainID, g.AccountID, uid).Scan(&domUID); err != nil {
				if errors.Is(err, pgx.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
			uid = domUID
		}
		spec := appinstall.GitRepo{UID: uint32(uid), Name: g.Name, RepoURL: g.RepoURL, Branch: g.Branch, DeployDir: g.DeployDir}
		if err := spec.Validate(); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO git_repositories (account_id, domain_id, name, repo_url, branch, deploy_dir, deploy_mode, webhook_token_hash)
			VALUES ($1, NULLIF($2,'')::uuid, $3, $4, $5, $6, $7, $8)
			RETURNING id::text`,
			g.AccountID, g.DomainID, g.Name, g.RepoURL, g.Branch, g.DeployDir, g.DeployMode, hashWebhookToken(secret)).
			Scan(&g.ID); err != nil {
			return mapConflict(err)
		}
		g.NodeID, g.UID, g.WebhookSecret = nodeID, uid, secret
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "git.repo.created", TargetKind: "account", TargetID: g.AccountID,
			Details: map[string]string{"name": g.Name, "branch": g.Branch},
		})
	})
	return g, err
}

func (db *DB) VerifyGitWebhook(ctx context.Context, id, token string) (GitRepository, bool, error) {
	var x GitRepository
	if !reUUID.MatchString(id) || token == "" {
		return x, false, nil
	}
	var storedHash string
	var notFound bool
	err := db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT g.id::text, g.account_id::text, p.username, a.node_id::text, coalesce(d.unix_uid, a.unix_uid),
			       g.name, g.repo_url, g.branch, g.deploy_dir, g.deploy_mode, g.webhook_token_hash
			  FROM git_repositories g
			  JOIN accounts a ON a.id = g.account_id
			  JOIN principals p ON p.id = a.principal_id
			  LEFT JOIN domains d ON d.id = g.domain_id
			 WHERE g.id = $1 AND a.deleted_at IS NULL AND a.status = 'active'`, id).
			Scan(&x.ID, &x.AccountID, &x.AccountName, &x.NodeID, &x.UID, &x.Name, &x.RepoURL, &x.Branch, &x.DeployDir, &x.DeployMode, &storedHash)
		if errors.Is(err, pgx.ErrNoRows) {
			notFound = true
			return nil
		}
		return err
	})
	if err != nil {
		return x, false, err
	}
	if notFound {
		return x, false, nil
	}
	return x, subtle.ConstantTimeCompare([]byte(storedHash), []byte(hashWebhookToken(token))) == 1, nil
}

func (db *DB) RecordGitDeploy(ctx context.Context, id, commit, statusStr string) error {
	return db.InScopedTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE git_repositories SET last_commit = $2, last_status = $3, last_deployed_at = now() WHERE id = $1`,
			id, commit, statusStr)
		return err
	})
}

func (db *DB) DeleteGitRepo(ctx context.Context, sc Scope, id, actorID string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM git_repositories WHERE id = $1 AND `+sc.where("account_id", 2), append([]any{id}, sc.args()...)...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return auditTx(ctx, tx, AuditEntry{ActorID: actorID, Via: "api", Action: "git.repo.deleted", TargetKind: "git_repo", TargetID: id})
	})
}

// ───────────────────────────── WordPress Preset Bundles

type WPPresetBundle struct {
	ID        string   `json:"id"`
	AccountID string   `json:"account_id,omitempty"`
	Name      string   `json:"name"`
	Plugins   []string `json:"plugins"`
	Themes    []string `json:"themes"`
}

func (db *DB) ListWPPresets(ctx context.Context, sc Scope) ([]WPPresetBundle, error) {
	var out []WPPresetBundle
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id::text, coalesce(account_id::text, ''), name, plugins, themes
			  FROM wp_preset_bundles
			 WHERE account_id IS NULL OR `+sc.where("account_id", 1)+`
			 ORDER BY name`, sc.args()...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (WPPresetBundle, error) {
			var b WPPresetBundle
			return b, r.Scan(&b.ID, &b.AccountID, &b.Name, &b.Plugins, &b.Themes)
		})
		return err
	})
	return out, err
}

var reWPSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func (db *DB) CreateWPPreset(ctx context.Context, b WPPresetBundle, actorID string) (WPPresetBundle, error) {
	b.Name = strings.TrimSpace(b.Name)
	if b.Name == "" || len(b.Name) > 64 || strings.ContainsAny(b.Name, "\r\n\x00") {
		return b, errors.New("wp: preset name required")
	}
	if b.AccountID != "" && !reUUID.MatchString(b.AccountID) {
		return b, ErrNotFound
	}
	if len(b.Plugins) > 50 || len(b.Themes) > 50 {
		return b, errors.New("wp: too many plugins or themes in preset")
	}
	for _, s := range append(slices.Clone(b.Plugins), b.Themes...) {
		if !reWPSlug.MatchString(s) {
			return b, fmt.Errorf("wp: invalid slug %q", s)
		}
	}
	if b.Plugins == nil {
		b.Plugins = []string{}
	}
	if b.Themes == nil {
		b.Themes = []string{}
	}
	err := db.InScopedTx(ctx, ownerScope(b.AccountID), func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO wp_preset_bundles (account_id, name, plugins, themes)
			VALUES (NULLIF($1, '')::uuid, $2, $3, $4) RETURNING id::text`,
			b.AccountID, b.Name, b.Plugins, b.Themes).Scan(&b.ID); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{ActorID: actorID, Via: "api", Action: "wordpress.preset.create", Details: b})
	})
	return b, err
}

func (db *DB) DeleteWPPreset(ctx context.Context, sc Scope, id, actorID string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			DELETE FROM wp_preset_bundles WHERE id = $1 AND (`+sc.where("account_id", 2)+` OR $2 = true)`,
			append([]any{id}, sc.args()...)...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return auditTx(ctx, tx, AuditEntry{ActorID: actorID, Via: "api", Action: "wordpress.preset.delete", TargetID: id})
	})
}

// ───────────────────────────── DNS Cluster Peers & Zone Templates

func (db *DB) ListDNSClusterPeers(ctx context.Context) ([]dnszone.ClusterPeer, error) {
	rows, err := db.Pool.Query(ctx, `
		SELECT id::text, name, host(ipv4), port, tsig_key_name, tsig_algo, enabled, last_status
		  FROM dns_cluster_peers ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (dnszone.ClusterPeer, error) {
		var p dnszone.ClusterPeer
		return p, r.Scan(&p.ID, &p.Name, &p.IPv4, &p.Port, &p.TSIGName, &p.TSIGAlgo, &p.Enabled, &p.LastStatus)
	})
}

func (db *DB) CreateDNSClusterPeer(ctx context.Context, p dnszone.ClusterPeer, seal Sealer, actorID string) (dnszone.ClusterPeer, error) {
	if p.Port == 0 {
		p.Port = 53
	}
	if p.TSIGAlgo == "" {
		p.TSIGAlgo = "hmac-sha256"
	}
	if err := dnszone.ValidateClusterPeer(p); err != nil {
		return p, err
	}
	var enc []byte
	if p.TSIGSecret != "" && seal != nil {
		var err error
		enc, err = seal([]byte(p.TSIGSecret), dnsAAD(p.Name))
		if err != nil {
			return p, err
		}
	}
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO dns_cluster_peers (name, ipv4, port, tsig_key_name, tsig_algo, tsig_secret_enc, enabled)
			VALUES ($1, $2::inet, $3, $4, $5, $6, true) RETURNING id::text`,
			p.Name, p.IPv4, p.Port, p.TSIGName, p.TSIGAlgo, enc).Scan(&p.ID); err != nil {
			return mapConflict(err)
		}
		p.Enabled = true
		p.TSIGSecret = ""
		return auditTx(ctx, tx, AuditEntry{ActorID: actorID, Via: "api", Action: "dns.cluster.peer_add", Details: p})
	})
	return p, err
}

func (db *DB) DeleteDNSClusterPeer(ctx context.Context, id, actorID string) error {
	if !reUUID.MatchString(id) {
		return ErrNotFound
	}
	return db.InTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM dns_cluster_peers WHERE id = $1`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return auditTx(ctx, tx, AuditEntry{ActorID: actorID, Via: "api", Action: "dns.cluster.peer_delete", TargetID: id})
	})
}

func (db *DB) ListAllDNSZoneOrigins(ctx context.Context) ([]string, error) {
	var out []string
	err := db.InScopedReadTx(ctx, AllAccounts, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT d.name FROM dns_zones z JOIN domains d ON d.id = z.domain_id
			 WHERE z.deleted_at IS NULL ORDER BY d.name`)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (string, error) {
			var s string
			return s, r.Scan(&s)
		})
		return err
	})
	return out, err
}

type DNSZoneTemplate struct {
	ID      string           `json:"id"`
	Name    string           `json:"name"`
	Records []dnszone.Record `json:"records"`
}

func (db *DB) ListDNSZoneTemplates(ctx context.Context) ([]DNSZoneTemplate, error) {
	rows, err := db.Pool.Query(ctx, `SELECT id::text, name, records FROM dns_zone_templates ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (DNSZoneTemplate, error) {
		var t DNSZoneTemplate
		var raw []byte
		if err := r.Scan(&t.ID, &t.Name, &raw); err != nil {
			return t, err
		}
		_ = json.Unmarshal(raw, &t.Records)
		return t, nil
	})
}

func (db *DB) SaveDNSZoneTemplate(ctx context.Context, t DNSZoneTemplate, actorID string) (DNSZoneTemplate, error) {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" || len(t.Name) > 64 {
		return t, errors.New("dns: template name required")
	}
	raw, _ := json.Marshal(t.Records)
	err := db.InTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			INSERT INTO dns_zone_templates (name, records) VALUES ($1, $2)
			ON CONFLICT (name) DO UPDATE SET records = EXCLUDED.records
			RETURNING id::text`, t.Name, raw).Scan(&t.ID); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{ActorID: actorID, Via: "api", Action: "dns.template.save", Details: t.Name})
	})
	return t, err
}

func (db *DB) ApplyDNSZoneTemplate(ctx context.Context, sc Scope, zoneID, tmplID string, vars dnszone.TemplateVars, actorID string) (int, error) {
	if !reUUID.MatchString(zoneID) || !reUUID.MatchString(tmplID) {
		return 0, ErrNotFound
	}
	var added int
	err := db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		var origin string
		err := tx.QueryRow(ctx, `
			SELECT d.name FROM dns_zones z JOIN domains d ON d.id = z.domain_id
			 WHERE z.id = $1 AND z.deleted_at IS NULL AND `+sc.where("z.account_id", 2),
			append([]any{zoneID}, sc.args()...)...).Scan(&origin)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT records FROM dns_zone_templates WHERE id = $1`, tmplID).Scan(&raw); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		var tmplRecs []dnszone.Record
		if err := json.Unmarshal(raw, &tmplRecs); err != nil {
			return fmt.Errorf("dns: invalid stored template: %w", err)
		}
		vars.Domain = origin
		expanded, err := dnszone.ExpandTemplate(origin, tmplRecs, vars)
		if err != nil {
			return err
		}
		for _, r := range expanded {
			if err := insertRecord(ctx, tx, zoneID, r); err == nil {
				added++
			}
		}
		c, err := zoneChange(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		if err := Enqueue(ctx, tx, c, 1); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{ActorID: actorID, Via: "api", Action: "dns.template.apply", TargetKind: "dns_zone", TargetID: zoneID, Details: map[string]int{"added": added}})
	})
	return added, err
}
