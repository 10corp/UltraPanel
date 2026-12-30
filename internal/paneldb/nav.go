package paneldb

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/10corp/ultrapanel/internal/nav"
)

// ServerProfileSettings persists the node/panel profile preset and explicit module overrides.
type ServerProfileSettings struct {
	Profile   nav.ServerProfile   `json:"server_profile"`
	Overrides map[nav.Module]bool `json:"module_overrides"`
}

func (db *DB) ServerProfile(ctx context.Context) (ServerProfileSettings, error) {
	out := ServerProfileSettings{
		Profile:   nav.ProfileFullStack,
		Overrides: map[nav.Module]bool{},
	}
	var prof string
	var raw []byte
	err := db.Pool.QueryRow(ctx, `SELECT server_profile, module_overrides FROM panel_profile_settings WHERE id = 1`).
		Scan(&prof, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	sp := nav.ServerProfile(prof)
	if !nav.ValidProfile(sp) {
		return out, fmt.Errorf("paneldb: invalid stored server_profile %q", prof)
	}
	out.Profile = sp
	if len(raw) > 0 {
		decoded := map[string]bool{}
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return out, fmt.Errorf("paneldb: decode module_overrides: %w", err)
		}
		for k, v := range decoded {
			m := nav.Module(k)
			if m == nav.ModCore || !nav.ValidModule(m) {
				continue
			}
			out.Overrides[m] = v
		}
	}
	return out, nil
}

func (db *DB) SaveServerProfile(ctx context.Context, s ServerProfileSettings, actorID string) error {
	if !nav.ValidProfile(s.Profile) {
		return fmt.Errorf("paneldb: unknown server profile %q", s.Profile)
	}
	clean := map[string]bool{}
	for m, enabled := range s.Overrides {
		if m == nav.ModCore {
			continue
		}
		if !nav.ValidModule(m) {
			return fmt.Errorf("paneldb: unknown module %q", m)
		}
		clean[string(m)] = enabled
	}
	raw, err := json.Marshal(clean)
	if err != nil {
		return err
	}
	return db.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO panel_profile_settings (id, server_profile, module_overrides, updated_at)
			VALUES (1, $1, $2::jsonb, now())
			ON CONFLICT (id) DO UPDATE SET
				server_profile = EXCLUDED.server_profile,
				module_overrides = EXCLUDED.module_overrides,
				updated_at = now()`,
			string(s.Profile), raw); err != nil {
			return err
		}
		return auditTx(ctx, tx, AuditEntry{
			ActorID: actorID, Via: "api", Action: "panel.profile_updated",
			Details: map[string]any{"server_profile": s.Profile, "module_overrides": clean},
		})
	})
}
