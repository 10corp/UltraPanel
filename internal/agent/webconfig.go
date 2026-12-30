package agent

import (
	"context"
	"errors"
	"os"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	"github.com/10corp/ultrapanel/internal/webconfig"
	"github.com/10corp/ultrapanel/internal/webstack"
)

func (s *Service) webConfigManager() *webconfig.Manager {
	if s.WebConfig != nil {
		return s.WebConfig
	}
	base := "/etc/ultrapanel/tenants"
	dryRun := false
	if s.Sites != nil {
		if s.Sites.Paths.TenantConfDir != "" {
			base = s.Sites.Paths.TenantConfDir
		}
		dryRun = s.Sites.DryRun
	}
	return &webconfig.Manager{
		SitesBaseDir:  base,
		BackupBaseDir: "/var/backups/webconfig",
		LockDir:       "/run/ultrapanel",
		DryRun:        dryRun,
	}
}

func (s *Service) resolveWebConfigServer(uid uint32, requested string) (string, error) {
	if s.Sites != nil && s.Sites.LockedWebServer != "" {
		if requested != "" && requested != s.Sites.LockedWebServer {
			return "", status.Errorf(codes.FailedPrecondition, "host web server is locked to %s", s.Sites.LockedWebServer)
		}
		return s.Sites.LockedWebServer, nil
	}
	if requested != "" {
		return requested, nil
	}
	if s.Sites != nil {
		var w *world
		if s.Sites.Specs != nil {
			w, _ = s.Sites.load()
		}
		return s.Sites.engineForUID(w, uid), nil
	}
	return webstack.Nginx, nil
}

// ManageWebConfig executes safe, locked, validated, and rollback-protected
// config operations against a tenant's rootless up-web sites directory.
func (s *Service) ManageWebConfig(ctx context.Context, req *agentv1.ManageWebConfigRequest) (*agentv1.ManageWebConfigResponse, error) {
	if s.Sites == nil && s.WebConfig == nil {
		return nil, status.Error(codes.FailedPrecondition, "node lacks web role")
	}
	uid := req.GetUnixUid()
	if uid < webstack.MinUID {
		return nil, status.Error(codes.InvalidArgument, "invalid tenant uid")
	}

	mgr := s.webConfigManager()
	resp := &agentv1.ManageWebConfigResponse{}

	populateLists := func(filterFile string) error {
		files, err := mgr.ListConfigs(uid)
		if err != nil {
			return err
		}
		for _, f := range files {
			resp.Files = append(resp.Files, &agentv1.WebConfigFileSpec{
				Name:       f.Name,
				SizeBytes:  f.SizeBytes,
				ModifiedAt: f.ModifiedAt.UTC().Format(time.RFC3339),
				Sha256:     f.SHA256,
			})
		}
		revs, err := mgr.ListRevisions(uid, filterFile)
		if err != nil {
			return err
		}
		for _, r := range revs {
			resp.Revisions = append(resp.Revisions, &agentv1.WebConfigRevisionSpec{
				Id:         r.ID,
				Timestamp:  r.Timestamp.UTC().Format(time.RFC3339),
				Actor:      r.Actor,
				TargetFile: r.TargetFile,
				Action:     r.Action,
				BackupPath: r.BackupPath,
				Sha256:     r.SHA256,
				Result:     r.Result,
				ExitCode:   int32(r.ExitCode),
				Detail:     r.Detail,
			})
		}
		return nil
	}

	switch req.GetAction() {
	case "", "list":
		if err := populateLists(req.GetFilename()); err != nil {
			return nil, mapWebConfigErr(err)
		}
		return resp, nil

	case "read":
		data, err := mgr.ReadConfig(uid, req.GetFilename())
		if err != nil {
			return nil, mapWebConfigErr(err)
		}
		resp.Content = data
		_ = populateLists(req.GetFilename())
		return resp, nil

	case "save":
		srv, err := s.resolveWebConfigServer(uid, req.GetServer())
		if err != nil {
			return nil, err
		}
		res, err := mgr.SaveConfig(ctx, webconfig.SaveRequest{
			UID:      uid,
			Server:   srv,
			Filename: req.GetFilename(),
			Content:  req.GetContent(),
			Actor:    req.GetActor(),
		})
		return buildWebConfigMutationResp(resp, res, err, populateLists, req.GetFilename())

	case "delete":
		srv, err := s.resolveWebConfigServer(uid, req.GetServer())
		if err != nil {
			return nil, err
		}
		res, err := mgr.DeleteConfig(ctx, webconfig.DeleteRequest{
			UID:      uid,
			Server:   srv,
			Filename: req.GetFilename(),
			Actor:    req.GetActor(),
		})
		return buildWebConfigMutationResp(resp, res, err, populateLists, "")

	case "rollback":
		srv, err := s.resolveWebConfigServer(uid, req.GetServer())
		if err != nil {
			return nil, err
		}
		res, err := mgr.RollbackRevision(ctx, webconfig.RollbackRequest{
			UID:        uid,
			Server:     srv,
			RevisionID: req.GetRevisionId(),
			Actor:      req.GetActor(),
		})
		return buildWebConfigMutationResp(resp, res, err, populateLists, "")

	default:
		return nil, status.Errorf(codes.InvalidArgument, "unsupported webconfig action %q", req.GetAction())
	}
}

func buildWebConfigMutationResp(
	resp *agentv1.ManageWebConfigResponse,
	res webconfig.Result,
	err error,
	populate func(string) error,
	filterFile string,
) (*agentv1.ManageWebConfigResponse, error) {
	if err != nil && !errors.Is(err, webconfig.ErrValidationFailed) && !errors.Is(err, webconfig.ErrBaselineInvalid) && !errors.Is(err, webconfig.ErrReloadFailed) {
		return nil, mapWebConfigErr(err)
	}
	resp.ExitCode = int32(res.ExitCode)
	resp.Output = res.Output
	resp.BackupPath = res.BackupPath
	resp.RevisionId = res.RevisionID
	resp.Restored = res.Restored
	_ = populate(filterFile)
	return resp, nil
}

func mapWebConfigErr(err error) error {
	switch {
	case errors.Is(err, webconfig.ErrInvalidTarget):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, webconfig.ErrBusy):
		return status.Error(codes.ResourceExhausted, err.Error())
	case errors.Is(err, os.ErrNotExist):
		return status.Error(codes.NotFound, err.Error())
	default:
		return status.Error(codes.Internal, err.Error())
	}
}
