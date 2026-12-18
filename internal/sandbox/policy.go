// Package sandbox is the orchestrator (DESIGN.md §5.7, spec 004): it builds
// hardened container configurations, refuses unsafe ones, runs containers
// through the Engine API with timeouts and bounded output, and removes
// everything a run created.
package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/1337-llama/tool-intake/internal/engine"
)

// Role names one container in a run (DESIGN.md §4.2).
type Role string

const (
	RoleAnalyzer  Role = "analyzer"  // C1
	RoleSinkhole  Role = "sinkhole"  // C2
	RoleInstall   Role = "install"   // C3
	RoleRun       Role = "run"       // C4
	RoleRecompute Role = "recompute" // C5
	RolePrefetch  Role = "prefetch"  // C0
)

// ScratchDir is the writable tmpfs of the run and recompute containers.
const ScratchDir = "/run/intake"

// RunNetworkPrefix starts the name of every Docker network a run creates;
// only C0 may join one, and the orchestrator creates it as internal.
const RunNetworkPrefix = "intake-"

// Labels on every container and image a run creates (AC-2).
const (
	LabelRun  = "intake.run"
	LabelRole = "intake.role"
)

// Resource limits for every sandbox container (§5.7).
const (
	PidsLimit = 256
	Memory    = 1 << 30
	NanoCPUs  = 2_000_000_000
	// Unprivileged is the user subject-facing containers run as.
	Unprivileged = "65534:65534"
)

// BaseEnv is the whole environment a container gets unless a phase adds
// to it explicitly. The host's environment is never passed (T-15).
var BaseEnv = []string{
	"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	"HOME=/tmp",
	"LANG=C.UTF-8",
}

// sinkholeCaps is the only capability set any container may add (AC-8).
var sinkholeCaps = []string{"NET_ADMIN", "NET_BIND_SERVICE", "SETGID", "SETUID"}

// Sysctls the engine sets in the sinkhole's shared namespace. The port
// floor stops a subject from binding the sinkhole's ports (T-11); IPv6 is
// disabled because v0.1 captures IPv4 only (§5.6). A kernel without IPv6
// has no such sysctl, and Docker refuses to start a container that sets it.
const (
	sysctlPortStart   = "net.ipv4.ip_unprivileged_port_start"
	sysctlDisableIPv6 = "net.ipv6.conf.all.disable_ipv6"
	// Docker allows unprivileged ICMP echo sockets by default; the sinkhole
	// can't record ICMP, so the namespace refuses it instead.
	sysctlPingGroup = "net.ipv4.ping_group_range"
)

// hostHasIPv6 reports whether the host kernel has IPv6; the engine is local
// (engine.SocketFromEnv accepts only a unix socket), so this is its kernel.
var hostHasIPv6 = func() bool {
	_, err := os.Stat("/proc/sys/net/ipv6")
	return err == nil
}

func sinkholeSysctls() map[string]string {
	m := map[string]string{sysctlPortStart: "1024", sysctlPingGroup: "1 0"}
	if hostHasIPv6() {
		m[sysctlDisableIPv6] = "1"
	}
	return m
}

// Hardened returns the configuration for role with the §5.7 defaults.
// network is "none" or "container:<id>" for the phases that join C2.
func Hardened(role Role, runID, image string, cmd []string, network string) engine.Config {
	pids := int64(PidsLimit)
	cfg := engine.Config{
		Image:  image,
		Cmd:    cmd,
		User:   Unprivileged,
		Env:    slices.Clone(BaseEnv),
		Labels: map[string]string{LabelRun: runID, LabelRole: string(role)},
		HostConfig: engine.HostConfig{
			NetworkMode: network,
			CapDrop:     []string{"ALL"},
			SecurityOpt: []string{"no-new-privileges:true"},
			Memory:      Memory,
			MemorySwap:  Memory, // no swap
			NanoCPUs:    NanoCPUs,
			PidsLimit:   &pids,
		},
	}
	switch role {
	case RoleAnalyzer:
		cfg.HostConfig.ReadonlyRootfs = true
		cfg.HostConfig.Tmpfs = map[string]string{"/tmp": "rw,noexec,nosuid,nodev,size=64m"}
	case RoleRun, RoleRecompute:
		// /tmp holds the installed subject (in I1), so the writable scratch
		// space, Bulwark's state included, is a separate tmpfs.
		cfg.HostConfig.ReadonlyRootfs = true
		cfg.HostConfig.Tmpfs = map[string]string{ScratchDir: "rw,noexec,nosuid,nodev,size=64m"}
	case RoleSinkhole:
		cfg.User = "0:0" // drops to 65534 itself after setup (AC-8)
		cfg.HostConfig.NetworkMode = "none"
		cfg.HostConfig.CapAdd = slices.Clone(sinkholeCaps)
		cfg.HostConfig.ReadonlyRootfs = true
		cfg.HostConfig.Sysctls = sinkholeSysctls()
	}
	return cfg
}

// ErrUnsafe wraps every refusal from Validate.
var ErrUnsafe = errors.New("unsafe container configuration")

func unsafe(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrUnsafe, fmt.Sprintf(format, a...))
}

// Validate refuses a configuration that breaks the sandbox rules (AC-3,
// AC-4). The orchestrator calls it before every create, so a later phase
// can't loosen isolation by accident.
func Validate(cfg engine.Config) error {
	role := Role(cfg.Labels[LabelRole])
	if cfg.Labels[LabelRun] == "" || role == "" {
		return unsafe("missing %s or %s label", LabelRun, LabelRole)
	}
	h := cfg.HostConfig
	if h.Privileged {
		return unsafe("privileged container")
	}
	if !slices.Contains(h.CapDrop, "ALL") {
		return unsafe("capabilities not dropped")
	}
	for _, c := range h.CapAdd {
		if role != RoleSinkhole || !slices.Contains(sinkholeCaps, strings.TrimPrefix(strings.ToUpper(c), "CAP_")) {
			return unsafe("capability %s added to %s", c, role)
		}
	}
	if !slices.ContainsFunc(h.SecurityOpt, func(s string) bool {
		return s == "no-new-privileges" || s == "no-new-privileges:true" || s == "no-new-privileges=true"
	}) {
		return unsafe("no-new-privileges not set")
	}
	for _, s := range h.SecurityOpt {
		if strings.HasSuffix(s, "unconfined") || strings.HasPrefix(s, "seccomp") || strings.HasPrefix(s, "apparmor") || strings.HasPrefix(s, "label") {
			return unsafe("security option %q", s)
		}
	}
	switch {
	case h.NetworkMode == "none":
	case strings.HasPrefix(h.NetworkMode, "container:") && role != RoleSinkhole && role != RolePrefetch && role != RoleRecompute && len(h.NetworkMode) > len("container:"):
	case role == RolePrefetch && strings.HasPrefix(h.NetworkMode, RunNetworkPrefix) && strings.HasSuffix(h.NetworkMode, "-prefetch"):
	default:
		return unsafe("network mode %q", h.NetworkMode)
	}
	for _, m := range []string{h.PidMode, h.IpcMode, h.UsernsMode} {
		if m != "" && m != "private" && m != "none" {
			return unsafe("namespace mode %q", m)
		}
	}
	for _, b := range h.Binds {
		parts := strings.Split(b, ":")
		if len(parts) < 3 || !slices.Contains(strings.Split(parts[2], ","), "ro") || slices.Contains(strings.Split(parts[2], ","), "rw") {
			return unsafe("bind %q is not read-only", b)
		}
		src := parts[0]
		if !path.IsAbs(src) {
			return unsafe("bind source %q is not an absolute path", src)
		}
		if base := path.Base(src); strings.Contains(base, "docker.sock") || strings.Contains(base, "containerd.sock") || strings.HasPrefix(path.Clean(src), "/var/run") || strings.HasPrefix(path.Clean(src), "/run") {
			return unsafe("bind %q exposes a runtime socket directory", b)
		}
	}
	if h.PidsLimit == nil || *h.PidsLimit <= 0 || *h.PidsLimit > PidsLimit || h.Memory <= 0 || h.Memory > Memory || h.NanoCPUs <= 0 || h.NanoCPUs > NanoCPUs {
		return unsafe("resource limits missing or above the defaults")
	}
	if cfg.Env == nil {
		return unsafe("environment not set explicitly")
	}
	if role == RoleSinkhole {
		want := sinkholeSysctls()
		if len(h.Sysctls) != len(want) {
			return unsafe("sinkhole sysctls %v, want %v", h.Sysctls, want)
		}
		for k, v := range want {
			if h.Sysctls[k] != v {
				return unsafe("sinkhole sysctl %s=%q", k, h.Sysctls[k])
			}
		}
		return nil
	}
	if len(h.Sysctls) != 0 {
		return unsafe("sysctls on %s", role)
	}
	if u := strings.SplitN(cfg.User, ":", 2)[0]; u == "" || u == "0" || u == "root" {
		return unsafe("%s runs as root", role)
	}
	return nil
}
