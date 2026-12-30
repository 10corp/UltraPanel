package appinstall

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/10corp/ultrapanel/internal/webstack"
)

// Supported runtime stacks & default container images for non-PHP web apps (rootless Podman).
var (
	SupportedRuntimes = map[string][]string{
		"nodejs": {"22", "24"},
	}

	reAppName    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,31}$`)
	reStartupCmd = regexp.MustCompile(`^[A-Za-z0-9._/: =,@+-]{1,160}$`)
)

// RuntimeApp models a rootless Podman Node.js application container
// running strictly unprivileged under tenant UID on loopback port 127.0.0.1:<Port>.
type RuntimeApp struct {
	ID            string
	UID           uint32
	Name          string
	Runtime       string // nodejs
	Version       string // LTS only: "22" | "24"
	RootfsDir     string // optional local rootfs e.g. /var/lib/ultrapanel/nodejs/22
	Docroot       string // relative to /srv/tenants/<uid>
	Port          int    // 1024..65535 loopback port
	StartupCmd    string // e.g. "node index.js"
	CPUMillicores int    // 250, 500, 1000 (clamped to tenant plan limit)
	MemoryMB      int    // 256, 1024, 2048 (clamped to tenant plan limit)
	TasksMax      int    // 100..1000 (clamped to tenant plan limit)
	IOPSLimit     int    // 0 = unlimited; else tenant plan IOReadIOPSMax/IOWriteIOPSMax
	InstallDeps   bool
}

func (r RuntimeApp) Validate() error {
	if r.UID < webstack.MinUID {
		return fmt.Errorf("appinstall: invalid uid %d", r.UID)
	}
	if !reAppName.MatchString(r.Name) {
		return fmt.Errorf("appinstall: app name %q must be 2-32 lowercase alphanumeric/hyphen chars", r.Name)
	}
	vers, ok := SupportedRuntimes[r.Runtime]
	if !ok {
		return fmt.Errorf("appinstall: unsupported runtime %q", r.Runtime)
	}
	if !slices.Contains(vers, r.Version) {
		return fmt.Errorf("appinstall: unsupported %s version %q (allowed: %v)", r.Runtime, r.Version, vers)
	}
	if !webstack.ValidDocroot(r.Docroot) {
		return fmt.Errorf("appinstall: invalid docroot %q", r.Docroot)
	}
	if !webstack.ValidAppPort(uint32(r.Port)) {
		return fmt.Errorf("appinstall: port %d is reserved or out of allowed runtime range", r.Port)
	}
	if r.StartupCmd != "" && !reStartupCmd.MatchString(r.StartupCmd) {
		return errorsInvalidCmd(r.StartupCmd)
	}
	return nil
}

func errorsInvalidCmd(cmd string) error {
	return fmt.Errorf("appinstall: unsafe startup command %q (shell metacharacters rejected)", cmd)
}

func (r RuntimeApp) Image() string {
	switch r.Runtime {
	case "nodejs":
		return fmt.Sprintf("docker.io/library/node:%s-alpine", r.Version)
	default:
		return ""
	}
}

func (r RuntimeApp) DefaultStartup() string {
	if r.StartupCmd != "" {
		return r.StartupCmd
	}
	switch r.Runtime {
	case "nodejs":
		return "node index.js"
	default:
		return ""
	}
}

func (r RuntimeApp) UnitName() string {
	return fmt.Sprintf("up-app-%s-%d", r.Name, r.UID)
}

// InstallDepsPodmanArgs returns argv for running `npm install --omit=dev` inside an ephemeral
// rootless container bound to the tenant's docroot (zero shell interpolation).
func (r RuntimeApp) InstallDepsPodmanArgs(tenantHome string) ([]string, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	appDir := strings.TrimRight(tenantHome, "/") + "/" + r.Docroot
	args := []string{
		"podman", "run", "--rm",
		"--cap-drop=ALL", "--security-opt=no-new-privileges",
		"--cpus=1", "--pids-limit=128", "--memory=512m",
		"-v", appDir + ":/app:Z",
		"-w", "/app",
	}
	if root := strings.TrimSpace(r.RootfsDir); root != "" {
		if !path.IsAbs(root) || strings.ContainsAny(root, "\r\n ") {
			return nil, fmt.Errorf("appinstall: invalid rootfs dir %q", root)
		}
		args = append(args, "--rootfs", root)
	} else {
		args = append(args, r.Image())
	}
	return append(args, "npm", "install", "--omit=dev", "--no-audit", "--no-fund"), nil
}

// RenderQuadlet emits a rootless Podman systemd .container Quadlet file confined to 127.0.0.1:<Port>.
func (r RuntimeApp) RenderQuadlet(tenantHome string) (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	sourceLine := "Image=" + r.Image()
	if root := strings.TrimSpace(r.RootfsDir); root != "" {
		if !path.IsAbs(root) || strings.ContainsAny(root, "\r\n ") {
			return "", fmt.Errorf("appinstall: invalid rootfs dir %q", root)
		}
		sourceLine = "Rootfs=" + root
	}
	cpu := r.CPUMillicores
	if cpu <= 0 {
		cpu = 250
	}
	mem := r.MemoryMB
	if mem <= 0 {
		mem = 256
	} else if mem < 64 {
		mem = 64
	}
	tasks := r.TasksMax
	if tasks <= 0 {
		tasks = 100
	} else if tasks < 16 {
		tasks = 16
	}
	quotaPct := max((cpu+9)/10, 5)
	cleanHome := strings.TrimRight(tenantHome, "/")
	appDir := cleanHome + "/" + r.Docroot
	execParts := strings.Fields(r.DefaultStartup())
	execLine := strings.Join(execParts, " ")

	var iopsLines strings.Builder
	if r.IOPSLimit > 0 {
		fmt.Fprintf(&iopsLines, "IOReadIOPSMax=/ %d\nIOWriteIOPSMax=/ %d\n", r.IOPSLimit, r.IOPSLimit)
		if root := path.Dir(cleanHome); root != "" && root != "." && root != "/" && strings.HasPrefix(root, "/") {
			fmt.Fprintf(&iopsLines, "IOReadIOPSMax=%s %d\nIOWriteIOPSMax=%s %d\n", root, r.IOPSLimit, root, r.IOPSLimit)
		}
	}

	return fmt.Sprintf(`# Managed by panel-agent; rootless non-PHP runtime Quadlet.
[Unit]
Description=UltraPanel %s app %s (uid %d)
After=network-online.target

[Container]
ContainerName=%s
%s
Exec=%s
WorkingDir=/app
Volume=%s:/app:Z
PublishPort=127.0.0.1:%d:%d
Network=pasta:--no-map-gw
ReadOnly=true
Tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m
Environment=PORT=%d
Environment=HOST=0.0.0.0
DropCapability=ALL
NoNewPrivileges=true
SecurityLabelNested=false
PidsLimit=%d

[Service]
Restart=always
RestartSec=3
CPUQuota=%d%%
MemoryMax=%dM
MemorySwapMax=0
TasksMax=%d
%s
[Install]
WantedBy=default.target
`, r.Runtime, r.Name, r.UID, r.UnitName(), sourceLine, execLine, appDir, r.Port, r.Port, r.Port, tasks, quotaPct, mem, tasks, iopsLines.String()), nil
}
