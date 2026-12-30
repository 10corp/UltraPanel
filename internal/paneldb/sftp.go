package paneldb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/webstack"
)

// MaxSFTPKeys caps SSH keys per customer account.
const MaxSFTPKeys = 25

// SFTPKey is one authorized SSH public key stored for a tenant's chrooted internal-sftp login.
type SFTPKey struct {
	ID, Label, PublicKey, Fingerprint string
	CreatedAt                         time.Time
}

// SFTPSite identifies a per-website isolated SFTP target (t<site_uid>).
type SFTPSite struct {
	ID   string
	Name string
	UID  int
}

// SFTPInfo describes an account's isolated SFTP connection state and authorized keys.
type SFTPInfo struct {
	AccountID, Username, Hostname, Status string
	UID                                   int
	Enabled                               bool
	Sites                                 []SFTPSite
	Keys                                  []SFTPKey
	Problem                               string
	Desired, Observed                     int64
}

// SFTPByAccount returns SFTP status, node hostname, chroot username, and authorized keys.
func (db *DB) SFTPByAccount(ctx context.Context, sc Scope, accountID string) (SFTPInfo, error) {
	var info SFTPInfo
	if !reUUID.MatchString(accountID) {
		return info, ErrNotFound
	}
	err := db.InScopedReadTx(ctx, sc, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			SELECT a.id::text, p.username, n.hostname, a.status, a.unix_uid, a.sftp_enabled,
			       coalesce((SELECT c->>'message' FROM jsonb_array_elements(a.conditions) c
			                  WHERE c->>'type' = 'SFTP' AND c->>'status' = 'false' LIMIT 1), ''),
			       a.desired_generation, a.observed_generation
			  FROM accounts a JOIN principals p ON p.id = a.principal_id JOIN nodes n ON n.id = a.node_id
			 WHERE a.id = $1 AND a.deleted_at IS NULL AND `+sc.where("a.id", 2),
			append([]any{accountID}, sc.args()...)...).
			Scan(&info.AccountID, &info.Username, &info.Hostname, &info.Status, &info.UID, &info.Enabled,
				&info.Problem, &info.Desired, &info.Observed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT id::text, label, public_key, fingerprint, created_at
			  FROM sftp_keys WHERE account_id = $1 ORDER BY created_at DESC`, accountID)
		if err != nil {
			return err
		}
		info.Keys, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (SFTPKey, error) {
			var k SFTPKey
			return k, r.Scan(&k.ID, &k.Label, &k.PublicKey, &k.Fingerprint, &k.CreatedAt)
		})
		if err != nil {
			return err
		}
		srows, err := tx.Query(ctx, `
			SELECT id::text, name, coalesce(unix_uid, $2)
			  FROM domains
			 WHERE account_id = $1 AND deleted_at IS NULL AND kind IN ('primary', 'addon')
			 ORDER BY (kind = 'primary') DESC, name ASC`, accountID, info.UID)
		if err != nil {
			return err
		}
		info.Sites, err = pgx.CollectRows(srows, func(r pgx.CollectableRow) (SFTPSite, error) {
			var s SFTPSite
			return s, r.Scan(&s.ID, &s.Name, &s.UID)
		})
		return err
	})
	return info, err
}

// SetSFTPEnabled toggles chrooted internal-sftp access for the account and reconciles the node.
func (db *DB) SetSFTPEnabled(ctx context.Context, sc Scope, accountID string, enabled bool) error {
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if status, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		} else if status == "terminating" {
			return ErrNotFound
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET sftp_enabled = $2 WHERE id = $1`, accountID, enabled); err != nil {
			return err
		}
		return pushTenant(ctx, tx, accountID)
	})
}

// SetSFTPPassword sends a one-shot sealed SFTP password to the account's node.
// The password is removed from the outbox after delivery and is never stored in paneldb.
func (db *DB) SetSFTPPassword(ctx context.Context, sc Scope, accountID, password string, seal Sealer) error {
	if len(password) < 8 || len(password) > 256 || strings.ContainsAny(password, "\x00\r\n:") {
		return fmt.Errorf("sftp password must be 8 to 256 characters and cannot contain ':' or line breaks")
	}
	if seal == nil {
		return fmt.Errorf("sftp password sealer not configured")
	}
	return db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if status, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		} else if status == "terminating" {
			return ErrNotFound
		}
		p, nodeID, err := tenantPayload(ctx, tx, accountID)
		if err != nil {
			return err
		}
		var gen int64
		if err := tx.QueryRow(ctx, `UPDATE accounts SET desired_generation = desired_generation + 1 WHERE id = $1 RETURNING desired_generation`,
			accountID).Scan(&gen); err != nil {
			return err
		}
		secJSON, _ := json.Marshal(struct {
			SftpPassword string `json:"sftp_password"`
		}{SftpPassword: password})
		sealed, err := seal(secJSON, SecretAAD(KindTenant, accountID, gen))
		if err != nil {
			return err
		}
		return Enqueue(ctx, tx, Change{Kind: KindTenant, ID: accountID, NodeID: nodeID, Payload: p, SecretEnc: sealed}, gen)
	})
}

// AddSFTPKey adds a validated SSH public key for the account and reconciles authorized_keys.
func (db *DB) AddSFTPKey(ctx context.Context, sc Scope, accountID, label, publicKey string) (id string, err error) {
	label = strings.TrimSpace(label)
	if label == "" || len([]rune(label)) > 64 || strings.ContainsAny(label, "\x00\r\n") {
		return "", fmt.Errorf("key label is required (up to 64 characters)")
	}
	norm, fp, ok := webstack.ParseSSHPublicKey(publicKey)
	if !ok {
		return "", fmt.Errorf("paste a valid OpenSSH public key (ssh-ed25519, ssh-rsa, or ecdsa-sha2-nistp256/384/521) without leading options")
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if status, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		} else if status == "terminating" {
			return ErrNotFound
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM sftp_keys WHERE account_id = $1`, accountID).Scan(&count); err != nil {
			return err
		}
		if count >= MaxSFTPKeys {
			return fmt.Errorf("maximum %d SSH keys reached", MaxSFTPKeys)
		}
		if err := tx.QueryRow(ctx, `
			INSERT INTO sftp_keys (account_id, label, public_key, fingerprint) VALUES ($1, $2, $3, $4)
			RETURNING id::text`, accountID, label, norm, fp).Scan(&id); err != nil {
			return mapConflict(err)
		}
		return pushTenant(ctx, tx, accountID)
	})
	return id, err
}

// DeleteSFTPKey removes a stored SSH public key and reconciles the node's authorized_keys.
func (db *DB) DeleteSFTPKey(ctx context.Context, sc Scope, accountID, keyID string) (label string, err error) {
	if !reUUID.MatchString(keyID) {
		return "", ErrNotFound
	}
	err = db.InScopedTx(ctx, sc, func(tx pgx.Tx) error {
		if status, _, err := lockAccount(ctx, tx, sc, accountID); err != nil {
			return err
		} else if status == "terminating" {
			return ErrNotFound
		}
		if err := tx.QueryRow(ctx, `DELETE FROM sftp_keys WHERE id = $1 AND account_id = $2 RETURNING label`,
			keyID, accountID).Scan(&label); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		return pushTenant(ctx, tx, accountID)
	})
	return label, err
}
