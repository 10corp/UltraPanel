package paneldb

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// TOTPAAD binds a sealed TOTP secret to one principal row.
func TOTPAAD(principalID string) []byte { return []byte("principal:totp:" + principalID) }

// EnableTOTP stores an authenticator secret and replaces the principal's recovery codes.
func (db *DB) EnableTOTP(ctx context.Context, principalID string, secretEnc []byte, recoveryHashes [][]byte) error {
	return db.InTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE principals SET totp_secret_enc = $2, totp_enabled = true WHERE id = $1`,
			principalID, secretEnc)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if _, err := tx.Exec(ctx, `DELETE FROM totp_recovery_codes WHERE principal_id = $1`, principalID); err != nil {
			return err
		}
		for _, h := range recoveryHashes {
			if _, err := tx.Exec(ctx, `
				INSERT INTO totp_recovery_codes (principal_id, code_hash) VALUES ($1, $2)`,
				principalID, h); err != nil {
				return err
			}
		}
		return nil
	})
}

// DisableTOTP clears TOTP 2FA and removes stored recovery codes for a principal.
func (db *DB) DisableTOTP(ctx context.Context, principalID string) error {
	return db.InTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE principals SET totp_secret_enc = NULL, totp_enabled = false WHERE id = $1`, principalID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		_, err = tx.Exec(ctx, `DELETE FROM totp_recovery_codes WHERE principal_id = $1`, principalID)
		return err
	})
}

// PrincipalTOTP fetches a principal's TOTP status and sealed secret.
func (db *DB) PrincipalTOTP(ctx context.Context, principalID string) (enabled bool, secretEnc []byte, err error) {
	err = db.Pool.QueryRow(ctx, `SELECT totp_enabled, totp_secret_enc FROM principals WHERE id = $1`, principalID).
		Scan(&enabled, &secretEnc)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil, ErrNotFound
	}
	return enabled, secretEnc, err
}

// RecoveryCodesRemaining counts unused TOTP recovery codes for a principal.
func (db *DB) RecoveryCodesRemaining(ctx context.Context, principalID string) (int, error) {
	var n int
	err := db.Pool.QueryRow(ctx, `
		SELECT count(*) FROM totp_recovery_codes WHERE principal_id = $1 AND used_at IS NULL`, principalID).Scan(&n)
	return n, err
}

// ConsumeRecoveryCode burns one matching unused recovery code atomically.
func (db *DB) ConsumeRecoveryCode(ctx context.Context, principalID string, codeHash []byte) (bool, error) {
	var ok bool
	err := db.Pool.QueryRow(ctx, `
		UPDATE totp_recovery_codes SET used_at = now()
		 WHERE id = (
			SELECT id FROM totp_recovery_codes
			 WHERE principal_id = $1 AND code_hash = $2 AND used_at IS NULL
			 LIMIT 1 FOR UPDATE
		 )
		RETURNING true`, principalID, codeHash).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return ok, err
}
