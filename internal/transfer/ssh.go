package transfer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/10corp/ultrapanel/internal/pkgacct"
	"github.com/10corp/ultrapanel/internal/restorepkg"
)

var (
	reSafeSSHHost   = regexp.MustCompile(`^(\[[0-9A-Fa-f:%]+\]|[A-Za-z0-9._-]+)$`)
	reSafeSSHUser   = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	reSafeRemoteBin = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)
	reSafeAcctRef   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// SSHConfig describes a remote UltraPanel host reachable via OpenSSH without interactive prompts.
type SSHConfig struct {
	Host                  string
	Port                  int    // 0 defaults to 22
	User                  string // empty defaults to root
	IdentityFile          string
	KnownHostsFile        string
	StrictHostKeyChecking string // empty defaults to "yes"; "yes" or "accept-new"
	SSHBin                string // empty defaults to "ssh"
	RemoteBin             string // empty defaults to "restorepkg" (push) or "pkgacct" (pull)
	ConnectTimeoutSec     int    // 0 defaults to 15

	// Command overrides exec.CommandContext for testing custom pipes/transports.
	Command func(ctx context.Context, name string, args ...string) *exec.Cmd
}

func (c SSHConfig) command(ctx context.Context, name string, args ...string) *exec.Cmd {
	if c.Command != nil {
		return c.Command(ctx, name, args...)
	}
	return exec.CommandContext(ctx, name, args...)
}

func (c SSHConfig) normalized(defaultRemoteBin string) (SSHConfig, error) {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" || strings.HasPrefix(c.Host, "-") || !reSafeSSHHost.MatchString(c.Host) {
		return c, fmt.Errorf("transfer: invalid ssh host %q", c.Host)
	}
	c.User = strings.TrimSpace(c.User)
	if c.User == "" {
		c.User = "root"
	}
	if strings.HasPrefix(c.User, "-") || !reSafeSSHUser.MatchString(c.User) {
		return c, fmt.Errorf("transfer: invalid ssh user %q", c.User)
	}
	if c.Port == 0 {
		c.Port = 22
	}
	if c.Port < 1 || c.Port > 65535 {
		return c, fmt.Errorf("transfer: invalid ssh port %d", c.Port)
	}
	if c.StrictHostKeyChecking == "" {
		c.StrictHostKeyChecking = "yes"
	}
	if c.StrictHostKeyChecking != "yes" && c.StrictHostKeyChecking != "accept-new" {
		return c, fmt.Errorf("transfer: StrictHostKeyChecking must be 'yes' or 'accept-new' (got %q)", c.StrictHostKeyChecking)
	}
	if strings.ContainsAny(c.IdentityFile, "\r\n\x00") || strings.ContainsAny(c.KnownHostsFile, "\r\n\x00") {
		return c, errors.New("transfer: invalid SSH key or known_hosts path")
	}
	if c.SSHBin == "" {
		c.SSHBin = "ssh"
	}
	if !reSafeRemoteBin.MatchString(c.SSHBin) || strings.HasPrefix(c.SSHBin, "-") {
		return c, fmt.Errorf("transfer: invalid ssh binary %q", c.SSHBin)
	}
	if c.RemoteBin == "" {
		c.RemoteBin = defaultRemoteBin
	}
	if !reSafeRemoteBin.MatchString(c.RemoteBin) || strings.HasPrefix(c.RemoteBin, "-") {
		return c, fmt.Errorf("transfer: invalid remote binary %q", c.RemoteBin)
	}
	if c.ConnectTimeoutSec <= 0 {
		c.ConnectTimeoutSec = 15
	}
	return c, nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func buildRemoteCmd(bin string, args []string) string {
	parts := make([]string, 0, 1+len(args))
	parts = append(parts, shellQuote(bin))
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	return strings.Join(parts, " ")
}

func buildSSHArgs(cfg SSHConfig, remoteArgs []string) []string {
	args := []string{
		"-T",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=" + strconv.Itoa(cfg.ConnectTimeoutSec),
		"-o", "StrictHostKeyChecking=" + cfg.StrictHostKeyChecking,
		"-p", strconv.Itoa(cfg.Port),
	}
	if cfg.IdentityFile != "" {
		args = append(args, "-i", cfg.IdentityFile, "-o", "IdentitiesOnly=yes")
	}
	if cfg.KnownHostsFile != "" {
		args = append(args, "-o", "UserKnownHostsFile="+cfg.KnownHostsFile)
	}
	args = append(args, "--", cfg.User+"@"+cfg.Host, buildRemoteCmd(cfg.RemoteBin, remoteArgs))
	return args
}

// RemoteRestoreArgs returns sanitized CLI flags matching cmd/restorepkg/main.go.
func (r RemoteRestoreOptions) CLIArgs() []string {
	args := []string{"-file", "-"}
	if r.DryRun {
		args = append(args, "-dry-run")
	}
	if r.Username != "" {
		args = append(args, "-username", r.Username)
	}
	if r.Email != "" {
		args = append(args, "-email", r.Email)
	}
	if r.Plan != "" {
		args = append(args, "-plan", r.Plan)
	}
	if r.Node != "" {
		args = append(args, "-node", r.Node)
	}
	if r.Reseller != "" {
		args = append(args, "-reseller", r.Reseller)
	}
	if r.HomeRoot != "" {
		args = append(args, "-home-root", r.HomeRoot)
	}
	if r.MySQLSocket != "" {
		args = append(args, "-mysql-socket", r.MySQLSocket)
	}
	if r.MySQLUser != "" {
		args = append(args, "-mysql-user", r.MySQLUser)
	}
	if r.Chown != nil {
		args = append(args, fmt.Sprintf("-chown=%t", *r.Chown))
	}
	if r.VerifyChecksums != nil {
		args = append(args, fmt.Sprintf("-verify=%t", *r.VerifyChecksums))
	}
	return args
}

// CLIArgs returns sanitized CLI flags matching cmd/pkgacct/main.go.
func (e RemoteExportOptions) CLIArgs(accountRef string, format pkgacct.Compression) ([]string, error) {
	accountRef = strings.TrimSpace(accountRef)
	if !reSafeAcctRef.MatchString(accountRef) {
		return nil, fmt.Errorf("transfer: invalid remote account ref %q", accountRef)
	}
	if format == "" {
		format = pkgacct.CompressionZstd
	}
	args := []string{"-account", accountRef, "-out", "-", "-format", string(format)}
	if e.HomeRoot != "" {
		args = append(args, "-home-root", e.HomeRoot)
	}
	if e.MySQLSocket != "" {
		args = append(args, "-mysql-socket", e.MySQLSocket)
	}
	if e.MySQLUser != "" {
		args = append(args, "-mysql-user", e.MySQLUser)
	}
	if e.IncludePasswordHash != nil {
		args = append(args, fmt.Sprintf("-include-password-hash=%t", *e.IncludePasswordHash))
	}
	return args, nil
}

type cliRestoreSummary struct {
	Username        string            `json:"username"`
	NewUID          int               `json:"unix_uid"`
	AccountID       string            `json:"account_id"`
	HomeFiles       int64             `json:"home_files"`
	HomeBytes       int64             `json:"home_bytes"`
	DatabasesLoaded []string          `json:"databases_loaded"`
	DBMap           map[string]string `json:"db_map"`
	DBUserPasswords map[string]string `json:"db_user_passwords"`
	ChecksumOK      bool              `json:"checksum_ok"`
	Warnings        []string          `json:"warnings"`
}

func (s cliRestoreSummary) toReport() restorepkg.RestoreReport {
	return restorepkg.RestoreReport{
		HomeFiles:       s.HomeFiles,
		HomeBytes:       s.HomeBytes,
		DatabasesLoaded: s.DatabasesLoaded,
		ChecksumOK:      s.ChecksumOK,
		Warnings:        s.Warnings,
		Provision: restorepkg.ProvisionResult{
			Username:        s.Username,
			NewUID:          s.NewUID,
			AccountID:       s.AccountID,
			DBMap:           s.DBMap,
			DBUserPasswords: s.DBUserPasswords,
		},
	}
}

// PushOverSSH streams a .tar.zst (default) pkgacct bundle directly over an SSH stdin pipe
// into remote `restorepkg -file -` without writing an archive file to disk on either server.
func PushOverSSH(ctx context.Context, exp *pkgacct.Exporter, m pkgacct.Manifest, dst SSHConfig, ropts RemoteRestoreOptions, opts ...Options) (Result, error) {
	start := time.Now()
	cfg, err := dst.normalized("restorepkg")
	if err != nil {
		return Result{}, err
	}
	o := firstOpt(opts)

	sshArgs := buildSSHArgs(cfg, ropts.CLIArgs())
	cmd := cfg.command(ctx, cfg.SSHBin, sshArgs...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return Result{}, fmt.Errorf("transfer: ssh stdin pipe: %w", err)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return Result{}, fmt.Errorf("transfer: start %s: %w", cfg.SSHBin, err)
	}

	cs, sent, sendErr := PkgAcct(ctx, exp, m, stdin, o)
	_ = stdin.Close()
	waitErr := cmd.Wait()

	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return Result{}, fmt.Errorf("transfer: remote restorepkg over ssh (%v): %s", waitErr, msg)
		}
		return Result{}, errors.Join(fmt.Errorf("transfer: remote restorepkg over ssh: %w", waitErr), sendErr)
	}
	if sendErr != nil {
		return Result{}, sendErr
	}

	var rep restorepkg.RestoreReport
	if out := bytes.TrimSpace(stdout.Bytes()); len(out) > 0 {
		var sum cliRestoreSummary
		if jerr := json.Unmarshal(out, &sum); jerr != nil {
			return Result{}, fmt.Errorf("transfer: decode remote restorepkg output: %w", jerr)
		}
		rep = sum.toReport()
	}

	return Result{
		Mode:      ModeSSH,
		Format:    o.compression(),
		BytesSent: sent,
		Duration:  time.Since(start),
		Checksums: cs,
		Report:    rep,
	}, nil
}

// PullOverSSH invokes remote `pkgacct -out -` over SSH and streams its .tar.zst stdout
// pipe directly into local restorepkg.Restore without writing an archive file to disk.
func PullOverSSH(ctx context.Context, src SSHConfig, accountRef string, expOpts RemoteExportOptions, ropts restorepkg.Options, opts ...Options) (Result, error) {
	start := time.Now()
	cfg, err := src.normalized("pkgacct")
	if err != nil {
		return Result{}, err
	}
	o := firstOpt(opts)
	remoteArgs, err := expOpts.CLIArgs(accountRef, o.compression())
	if err != nil {
		return Result{}, err
	}

	sshArgs := buildSSHArgs(cfg, remoteArgs)
	cmd := cfg.command(ctx, cfg.SSHBin, sshArgs...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return Result{}, fmt.Errorf("transfer: ssh stdout pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		_ = stdout.Close()
		return Result{}, fmt.Errorf("transfer: start %s: %w", cfg.SSHBin, err)
	}

	rep, recvd, restoreErr := RestorePkg(ctx, stdout, ropts, o)
	// Drain any remaining stderr/exit state; closing stdout first unblocks remote pkgacct on early restore error.
	if restoreErr != nil {
		_ = stdout.Close()
	} else {
		_, _ = io.Copy(io.Discard, stdout)
	}
	waitErr := cmd.Wait()

	if waitErr != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return Result{}, fmt.Errorf("transfer: remote pkgacct over ssh (%v): %s (local: %v)", waitErr, msg, restoreErr)
		}
		if restoreErr != nil {
			return Result{}, restoreErr
		}
		return Result{}, fmt.Errorf("transfer: remote pkgacct over ssh: %w", waitErr)
	}
	if restoreErr != nil {
		return Result{}, restoreErr
	}

	return Result{
		Mode:          ModeSSH,
		Format:        o.compression(),
		BytesReceived: recvd,
		Duration:      time.Since(start),
		Report:        rep,
	}, nil
}
