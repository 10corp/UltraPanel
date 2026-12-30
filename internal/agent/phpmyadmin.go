package agent

import (
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	perconamysql "github.com/10corp/ultrapanel/internal/datastore/percona_mysql"
	"github.com/10corp/ultrapanel/internal/phpmyadmin"
	"github.com/10corp/ultrapanel/internal/webstack"
)

var ephemeralPMAPrivs = []string{
	"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "INDEX", "ALTER",
	"CREATE TEMPORARY TABLES", "LOCK TABLES", "EXECUTE", "CREATE VIEW", "SHOW VIEW",
	"CREATE ROUTINE", "ALTER ROUTINE", "EVENT", "TRIGGER", "REFERENCES",
}

func (s *Service) pmaManager() *phpmyadmin.Manager {
	if s.PhpMyAdmin != nil {
		return s.PhpMyAdmin
	}
	return &phpmyadmin.Manager{
		DryRun: s.DBs != nil && s.DBs.DryRun,
	}
}

// ManagePhpMyAdmin launches, inspects, or stops an ephemeral rootless Podman phpMyAdmin
// container scoped strictly to the requesting tenant's t<uid>_ schemas.
func (s *Service) ManagePhpMyAdmin(ctx context.Context, req *agentv1.ManagePhpMyAdminRequest) (*agentv1.ManagePhpMyAdminResponse, error) {
	if s.DBs == nil && s.PhpMyAdmin == nil {
		return nil, status.Error(codes.FailedPrecondition, "node lacks db role")
	}
	uid := req.GetUnixUid()
	if uid < webstack.MinUID {
		return nil, status.Error(codes.InvalidArgument, "invalid tenant uid")
	}

	mgr := s.pmaManager()

	// Reap any expired ephemeral containers and drop their temporary MySQL logins.
	if s.DBs != nil && s.DBs.Engine != nil {
		for _, exp := range mgr.CleanupExpired(ctx) {
			if exp.User != "" {
				_ = s.DBs.Engine.DropUser(ctx, exp.User, "localhost")
			}
		}
	}

	switch req.GetAction() {
	case "", "status":
		sess, ok := mgr.Status(uid)
		if !ok {
			return &agentv1.ManagePhpMyAdminResponse{Running: false}, nil
		}
		return &agentv1.ManagePhpMyAdminResponse{
			Container:     sess.ContainerName,
			Port:          sess.Port,
			EphemeralUser: sess.EphemeralUser,
			ExpiresAt:     sess.ExpiresAt.UTC().Format(time.RFC3339),
			Running:       true,
		}, nil

	case "stop":
		ephemUser, err := mgr.Stop(ctx, uid)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		if ephemUser != "" && s.DBs != nil && s.DBs.Engine != nil {
			_ = s.DBs.Engine.DropUser(ctx, ephemUser, "localhost")
		}
		return &agentv1.ManagePhpMyAdminResponse{
			Running: false,
			Message: "Ephemeral phpMyAdmin container stopped and temporary user removed.",
		}, nil

	case "launch":
		if err := phpmyadmin.ValidateDatabase(uid, req.GetDatabase()); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		grants := map[string][]string{}
		for _, db := range req.GetDatabases() {
			if err := phpmyadmin.ValidateDatabase(uid, db); err != nil {
				return nil, status.Error(codes.InvalidArgument, err.Error())
			}
			grants[db] = ephemeralPMAPrivs
		}
		if db := req.GetDatabase(); db != "" {
			grants[db] = ephemeralPMAPrivs
		}

		// Drop any previous ephemeral MySQL user for this tenant before replacing the container.
		if prev, ok := mgr.Status(uid); ok && prev.EphemeralUser != "" && s.DBs != nil && s.DBs.Engine != nil {
			_ = s.DBs.Engine.DropUser(ctx, prev.EphemeralUser, "localhost")
		}

		ttl := phpmyadmin.DefaultTTL
		if m := req.GetTtlMinutes(); m > 0 {
			ttl = time.Duration(m) * time.Minute
		}
		sess, pw, err := mgr.Launch(ctx, phpmyadmin.LaunchRequest{
			UID:      uid,
			Database: req.GetDatabase(),
			Host:     req.GetHost(),
			TTL:      ttl,
		})
		if err != nil {
			if errors.Is(err, phpmyadmin.ErrInvalidTarget) {
				return nil, status.Error(codes.InvalidArgument, err.Error())
			}
			return nil, status.Error(codes.Internal, err.Error())
		}

		if s.DBs != nil && s.DBs.Engine != nil {
			if err := s.DBs.Engine.EnsureUser(ctx, perconamysql.UserSpec{
				Username:           sess.EphemeralUser,
				Host:               "localhost",
				Password:           &pw,
				MaxUserConnections: 4,
				Grants:             grants,
			}); err != nil {
				_, _ = mgr.Stop(ctx, uid)
				return nil, status.Errorf(codes.Internal, "provision ephemeral mysql user: %v", err)
			}
		}

		return &agentv1.ManagePhpMyAdminResponse{
			Token:         sess.Token,
			Container:     sess.ContainerName,
			Port:          sess.Port,
			Url:           sess.URL,
			EphemeralUser: sess.EphemeralUser,
			ExpiresAt:     sess.ExpiresAt.UTC().Format(time.RFC3339),
			Running:       true,
			Message:       fmt.Sprintf("Started ephemeral %s (expires %s)", sess.ContainerName, sess.ExpiresAt.UTC().Format(time.RFC3339)),
		}, nil

	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported phpMyAdmin action %q", req.GetAction())
	}
}
