package agent

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	agentv1 "github.com/10corp/ultrapanel/gen/ultrapanel/agent/v1"
	perconamysql "github.com/10corp/ultrapanel/internal/datastore/percona_mysql"
	"github.com/10corp/ultrapanel/internal/firewall"
	"github.com/10corp/ultrapanel/internal/terminal"
	"github.com/10corp/ultrapanel/internal/wp"
)

func (s *Service) fwManager() firewall.Manager {
	if s.Firewall != nil {
		return *s.Firewall
	}
	return firewall.Manager{}
}

func (s *Service) wpManager() wp.Manager {
	if s.WP != nil {
		return *s.WP
	}
	return wp.Manager{}
}

func (s *Service) dryRunMode() bool {
	return (s.Tenants != nil && s.Tenants.DryRun) || (s.Sites != nil && s.Sites.DryRun)
}

func (s *Service) ApplyFirewallRules(ctx context.Context, req *agentv1.ApplyFirewallRulesRequest) (*agentv1.ApplyFirewallRulesResponse, error) {
	rules := make([]firewall.Rule, 0, len(req.GetRules()))
	for _, r := range req.GetRules() {
		rules = append(rules, firewall.Rule{
			ID:        r.GetId(),
			Comment:   r.GetComment(),
			Direction: r.GetDirection(),
			Action:    r.GetAction(),
			Proto:     r.GetProto(),
			PortSpec:  r.GetPortSpec(),
			CIDR:      r.GetCidr(),
			RateLimit: r.GetRateLimit(),
			Enabled:   r.GetEnabled(),
		})
	}
	rendered, err := firewall.RenderNftables(rules)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	if !s.dryRunMode() {
		if err := s.fwManager().Apply(ctx, rules); err != nil {
			return nil, status.Errorf(codes.Internal, "apply nftables rules: %v", err)
		}
	}
	return &agentv1.ApplyFirewallRulesResponse{RenderedRuleset: rendered}, nil
}

func (s *Service) ManageCrowdSec(ctx context.Context, req *agentv1.ManageCrowdSecRequest) (*agentv1.ManageCrowdSecResponse, error) {
	mgr := s.fwManager()
	switch req.GetAction() {
	case "", "list":
		if s.dryRunMode() && s.Firewall == nil {
			return &agentv1.ManageCrowdSecResponse{}, nil
		}
		decs, err := mgr.ListCrowdSecDecisions(ctx)
		if err != nil {
			return nil, status.Errorf(codes.Internal, "crowdsec list: %v", err)
		}
		out := make([]*agentv1.CrowdSecDecisionSpec, 0, len(decs))
		for _, d := range decs {
			out = append(out, &agentv1.CrowdSecDecisionSpec{
				Id: d.ID, Origin: d.Origin, Type: d.Type, Scope: d.Scope,
				Value: d.Value, Duration: d.Duration, Scenario: d.Scenario,
			})
		}
		return &agentv1.ManageCrowdSecResponse{Decisions: out}, nil
	case "ban":
		if !s.dryRunMode() || s.Firewall != nil {
			if err := mgr.BanIP(ctx, req.GetIp(), req.GetDuration(), req.GetReason()); err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "crowdsec ban: %v", err)
			}
		}
		return &agentv1.ManageCrowdSecResponse{}, nil
	case "unban":
		if !s.dryRunMode() || s.Firewall != nil {
			if err := mgr.UnbanDecision(ctx, req.GetDecisionId()); err != nil {
				return nil, status.Errorf(codes.InvalidArgument, "crowdsec unban: %v", err)
			}
		}
		return &agentv1.ManageCrowdSecResponse{}, nil
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unknown crowdsec action %q", req.GetAction())
	}
}

func (s *Service) ManageWordPress(ctx context.Context, req *agentv1.ManageWordPressRequest) (*agentv1.ManageWordPressResponse, error) {
	if s.Sites == nil {
		return nil, status.Error(codes.FailedPrecondition, "node lacks web role")
	}
	spec := wp.ExecSpec{
		UID:        req.GetUnixUid(),
		PHPVersion: req.GetPhpVersion(),
		HomeRoot:   s.Sites.Paths.TenantRoot,
		Docroot:    req.GetDocroot(),
	}
	if _, _, err := spec.Validate(); err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	mgr := s.wpManager()
	switch req.GetAction() {
	case "install":
		err := mgr.Install(ctx, spec, wp.InstallInput{
			SiteURL: req.GetSiteUrl(), Title: req.GetTitle(),
			AdminUser: req.GetAdminUser(), AdminPass: req.GetAdminPassword(), AdminEmail: req.GetAdminEmail(),
			DBName: req.GetDbName(), DBUser: req.GetDbUser(), DBPass: req.GetDbPassword(),
		})
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		return &agentv1.ManageWordPressResponse{Output: "WordPress installed"}, nil
	case "update":
		target := req.GetTarget()
		if target == "" {
			target = "all"
		}
		res, err := mgr.Update(ctx, spec, target)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		return &agentv1.ManageWordPressResponse{Output: res[target]}, nil
	case "clone":
		dst := spec
		dst.Docroot = req.GetStagingDocroot()
		if err := mgr.CloneToStaging(ctx, spec, dst, req.GetSiteUrl(), req.GetStagingUrl()); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		return &agentv1.ManageWordPressResponse{Output: "Cloned to " + dst.Docroot}, nil
	case "wpcli":
		out, err := mgr.SafeCommand(ctx, spec, req.GetWpArgs())
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		return &agentv1.ManageWordPressResponse{Output: out}, nil
	case "scan", "inventory":
		found, err := wp.ScanInventory(s.Sites.Paths.TenantRoot, spec.UID)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		out := make([]*agentv1.WordPressInstallSpec, 0, len(found))
		for _, f := range found {
			comps := make([]*agentv1.WordPressComponentSpec, 0, len(f.Components))
			for _, c := range f.Components {
				comps = append(comps, &agentv1.WordPressComponentSpec{
					Kind: c.Kind, Slug: c.Slug, Name: c.Name, Version: c.Version, Status: c.Status,
				})
			}
			out = append(out, &agentv1.WordPressInstallSpec{Docroot: f.Docroot, Version: f.Version, Components: comps})
		}
		return &agentv1.ManageWordPressResponse{Scanned: out}, nil
	case "debug":
		out, err := mgr.SetDebug(ctx, spec, req.GetDebugEnabled())
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		return &agentv1.ManageWordPressResponse{Output: out}, nil
	case "maintenance":
		out, err := mgr.SetMaintenance(ctx, spec, req.GetMaintenanceEnabled())
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		return &agentv1.ManageWordPressResponse{Output: out}, nil
	case "preset":
		out, err := mgr.ApplyPreset(ctx, spec, req.GetPresetPlugins(), req.GetPresetThemes())
		if err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
		return &agentv1.ManageWordPressResponse{Output: out}, nil
	case "push-staging":
		stagingSpec := spec
		stagingSpec.Docroot = req.GetStagingDocroot()
		if err := mgr.PushStagingToLive(ctx, stagingSpec, spec, req.GetStagingUrl(), req.GetSiteUrl()); err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		return &agentv1.ManageWordPressResponse{Output: "Pushed staging " + stagingSpec.Docroot + " to " + spec.Docroot}, nil
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unknown wordpress action %q", req.GetAction())
	}
}

func (s *Service) ContainerTerminal(stream agentv1.NodeAgent_ContainerTerminalServer) error {
	openChunk, err := stream.Recv()
	if err != nil {
		return err
	}
	bin, argv, err := terminal.ContainerExecArgs(terminal.Target{
		UID:        openChunk.GetUnixUid(),
		PHPVersion: openChunk.GetPhpVersion(),
	})
	if err != nil {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	ctx := stream.Context()
	if s.dryRunMode() {
		bin, argv = "cat", nil
	}
	cmd := exec.CommandContext(ctx, bin, argv...)
	if !s.dryRunMode() {
		uidStr := strconv.FormatUint(uint64(openChunk.GetUnixUid()), 10)
		cmd.Env = []string{
			"PATH=/usr/bin:/bin",
			"HOME=" + filepath.Join(s.Sites.Paths.TenantRoot, uidStr),
			"XDG_RUNTIME_DIR=/run/user/" + uidStr,
			"TERM=xterm-256color",
		}
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return status.Errorf(codes.Internal, "start container shell: %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Container output -> gRPC stream
	go func() {
		defer wg.Done()
		buf := make([]byte, 8192)
		for {
			n, rerr := stdout.Read(buf)
			if n > 0 {
				cp := make([]byte, n)
				copy(cp, buf[:n])
				if serr := stream.Send(&agentv1.TerminalChunk{Data: cp}); serr != nil {
					return
				}
			}
			if rerr != nil {
				_ = stream.Send(&agentv1.TerminalChunk{Eof: true})
				return
			}
		}
	}()

	// gRPC stream -> Container stdin
	go func() {
		defer wg.Done()
		defer func() { _ = stdin.Close() }()
		if len(openChunk.GetData()) > 0 {
			if _, werr := stdin.Write(openChunk.GetData()); werr != nil {
				return
			}
		}
		for {
			ch, rerr := stream.Recv()
			if errors.Is(rerr, io.EOF) || (ch != nil && ch.GetEof()) {
				return
			}
			if rerr != nil {
				return
			}
			if len(ch.GetData()) > 0 {
				if _, werr := stdin.Write(ch.GetData()); werr != nil {
					return
				}
			}
		}
	}()

	werr := cmd.Wait()
	wg.Wait()
	return werr
}

type mysqlProcessManager interface {
	ProcessList(ctx context.Context, uid uint32) ([]perconamysql.ProcessEntry, error)
	KillProcess(ctx context.Context, uid uint32, id int64) error
}

func (s *Service) ListDatabaseProcesses(ctx context.Context, req *agentv1.ListDatabaseProcessesRequest) (*agentv1.ListDatabaseProcessesResponse, error) {
	if s.DBs == nil {
		return nil, status.Error(codes.FailedPrecondition, "node lacks db role")
	}
	if req.GetUnixUid() < 100000 {
		return nil, status.Error(codes.InvalidArgument, "valid tenant unix_uid required")
	}
	pm, ok := s.DBs.Engine.(mysqlProcessManager)
	if !ok {
		return &agentv1.ListDatabaseProcessesResponse{}, nil
	}
	if req.GetKillId() > 0 {
		if err := pm.KillProcess(ctx, req.GetUnixUid(), req.GetKillId()); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
	}
	list, err := pm.ProcessList(ctx, req.GetUnixUid())
	if err != nil {
		return nil, status.Errorf(codes.Internal, "processlist: %v", err)
	}
	out := make([]*agentv1.DatabaseProcessSpec, 0, len(list))
	for _, p := range list {
		out = append(out, &agentv1.DatabaseProcessSpec{
			Id: p.ID, User: p.User, Host: p.Host, Db: p.DB,
			Command: p.Command, TimeSec: p.TimeSec, State: p.State, Info: p.Info,
		})
	}
	return &agentv1.ListDatabaseProcessesResponse{Processes: out}, nil
}
