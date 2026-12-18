package sandbox

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/1337-llama/tool-intake/internal/engine"
)

// Verifies: spec 004 AC-2, AC-3
func TestHardenedDefaultsPassValidate(t *testing.T) {
	for _, r := range []Role{RoleAnalyzer, RoleSinkhole, RoleInstall, RoleRun, RoleRecompute, RolePrefetch} {
		net := "none"
		if r == RoleInstall || r == RoleRun {
			net = "container:abc"
		}
		if r == RolePrefetch {
			net = "intake-run_x-prefetch"
		}
		cfg := Hardened(r, "run_x", "img", nil, net)
		if err := Validate(cfg); err != nil {
			t.Errorf("%s: %v", r, err)
		}
		if cfg.Labels[LabelRun] != "run_x" || cfg.Labels[LabelRole] != string(r) {
			t.Errorf("%s: labels %v", r, cfg.Labels)
		}
		for _, e := range cfg.Env {
			if !strings.HasPrefix(e, "PATH=") && !strings.HasPrefix(e, "HOME=") && !strings.HasPrefix(e, "LANG=") {
				t.Errorf("%s: unexpected env %q", r, e)
			}
		}
	}
	if Hardened(RoleRun, "r", "i", nil, "container:x").HostConfig.ReadonlyRootfs != true {
		t.Error("run phase must have a read-only rootfs")
	}
	if Hardened(RoleInstall, "r", "i", nil, "container:x").HostConfig.ReadonlyRootfs {
		t.Error("install phase needs a writable rootfs for docker diff")
	}
}

// Verifies: spec 004 AC-4 (T-01)
func TestValidateRefusals(t *testing.T) {
	cases := map[string]func(*engine.Config){
		"privileged":       func(c *engine.Config) { c.HostConfig.Privileged = true },
		"caps kept":        func(c *engine.Config) { c.HostConfig.CapDrop = nil },
		"cap added":        func(c *engine.Config) { c.HostConfig.CapAdd = []string{"SYS_ADMIN"} },
		"net_admin on run": func(c *engine.Config) { c.HostConfig.CapAdd = []string{"NET_ADMIN"} },
		"new privileges":   func(c *engine.Config) { c.HostConfig.SecurityOpt = nil },
		"seccomp off": func(c *engine.Config) {
			c.HostConfig.SecurityOpt = append(c.HostConfig.SecurityOpt, "seccomp=unconfined")
		},
		"host network":       func(c *engine.Config) { c.HostConfig.NetworkMode = "host" },
		"bridge network":     func(c *engine.Config) { c.HostConfig.NetworkMode = "bridge" },
		"default network":    func(c *engine.Config) { c.HostConfig.NetworkMode = "" },
		"host pid":           func(c *engine.Config) { c.HostConfig.PidMode = "host" },
		"host ipc":           func(c *engine.Config) { c.HostConfig.IpcMode = "host" },
		"host userns":        func(c *engine.Config) { c.HostConfig.UsernsMode = "host" },
		"docker socket":      func(c *engine.Config) { c.HostConfig.Binds = []string{"/var/run/docker.sock:/var/run/docker.sock:ro"} },
		"socket elsewhere":   func(c *engine.Config) { c.HostConfig.Binds = []string{"/home/u/docker.sock:/s:ro"} },
		"rw bind":            func(c *engine.Config) { c.HostConfig.Binds = []string{"/home/u/run:/in"} },
		"rw explicit":        func(c *engine.Config) { c.HostConfig.Binds = []string{"/home/u/run:/in:rw"} },
		"relative bind":      func(c *engine.Config) { c.HostConfig.Binds = []string{"run:/in:ro"} },
		"no pids limit":      func(c *engine.Config) { c.HostConfig.PidsLimit = nil },
		"no memory limit":    func(c *engine.Config) { c.HostConfig.Memory = 0 },
		"more cpus":          func(c *engine.Config) { c.HostConfig.NanoCPUs = 8e9 },
		"root user":          func(c *engine.Config) { c.User = "0:0" },
		"default user":       func(c *engine.Config) { c.User = "" },
		"inherited env":      func(c *engine.Config) { c.Env = nil },
		"sysctl on run":      func(c *engine.Config) { c.HostConfig.Sysctls = map[string]string{"net.ipv4.ip_forward": "1"} },
		"missing run label":  func(c *engine.Config) { delete(c.Labels, LabelRun) },
		"missing role label": func(c *engine.Config) { delete(c.Labels, LabelRole) },
	}
	for name, mut := range cases {
		cfg := Hardened(RoleRun, "run_x", "img", nil, "container:abc")
		mut(&cfg)
		if err := Validate(cfg); !errors.Is(err, ErrUnsafe) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	if Validate(Hardened(RoleRun, "run_x", "img", nil, "intake-run_x-prefetch")) == nil {
		t.Error("run phase joined the prefetch network")
	}
	if Validate(Hardened(RoleRecompute, "run_x", "img", nil, "container:sink")) == nil {
		t.Error("recompute joined the sinkhole namespace (C5 has no network)")
	}
	if Validate(Hardened(RoleRecompute, "run_x", "img", nil, "none")) != nil {
		t.Error("recompute with no network refused")
	}
	if Validate(Hardened(RolePrefetch, "run_x", "img", nil, "bridge")) == nil {
		t.Error("prefetch on the default bridge accepted")
	}
	if Validate(Hardened(RolePrefetch, "run_x", "img", nil, "container:sink")) == nil {
		t.Error("prefetch joined the sinkhole namespace")
	}
	sk := Hardened(RoleSinkhole, "run_x", "img", nil, "none")
	sk.HostConfig.Sysctls["net.ipv4.ip_unprivileged_port_start"] = "0"
	if Validate(sk) == nil {
		t.Error("sinkhole with port start 0 accepted (T-11)")
	}
	defer func(f func() bool) { hostHasIPv6 = f }(hostHasIPv6)
	hostHasIPv6 = func() bool { return true }
	sk = Hardened(RoleSinkhole, "run_x", "img", nil, "none")
	if sk.HostConfig.Sysctls[sysctlDisableIPv6] != "1" || Validate(sk) != nil {
		t.Error("IPv6 host: sinkhole must disable IPv6")
	}
	delete(sk.HostConfig.Sysctls, sysctlDisableIPv6)
	if Validate(sk) == nil {
		t.Error("IPv6 host: sinkhole without disable_ipv6 accepted")
	}
	sk = Hardened(RoleSinkhole, "run_x", "img", nil, "none")
	sk.HostConfig.NetworkMode = "container:other"
	if Validate(sk) == nil {
		t.Error("sinkhole joining another namespace accepted")
	}
}

// fakeEngine records calls; behavior is set per test.
type fakeEngine struct {
	mu        sync.Mutex
	created   []engine.Config
	removed   []string
	killed    bool
	waitBlock bool
	exit      int
	out       engine.Output
	listed    []engine.Summary
}

func (f *fakeEngine) Create(_ context.Context, _ string, c engine.Config) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, c)
	return "c1", nil
}
func (f *fakeEngine) Start(context.Context, string) error { return nil }
func (f *fakeEngine) Wait(ctx context.Context, _ string) (int, error) {
	f.mu.Lock()
	block := f.waitBlock && !f.killed
	f.mu.Unlock()
	if block {
		<-ctx.Done()
		return -1, ctx.Err()
	}
	return f.exit, nil
}
func (f *fakeEngine) Kill(context.Context, string) error {
	f.mu.Lock()
	f.killed = true
	f.mu.Unlock()
	return nil
}
func (f *fakeEngine) Stop(context.Context, string, time.Duration) error { return nil }
func (f *fakeEngine) Remove(_ context.Context, id string) error {
	f.mu.Lock()
	f.removed = append(f.removed, id)
	f.mu.Unlock()
	return nil
}
func (f *fakeEngine) Inspect(context.Context, string) (engine.State, error) {
	return engine.State{}, nil
}
func (f *fakeEngine) Logs(context.Context, string, int) (engine.Output, error) { return f.out, nil }
func (f *fakeEngine) Containers(context.Context, string) ([]engine.Summary, error) {
	return f.listed, nil
}
func (f *fakeEngine) Images(context.Context, string) ([]engine.Summary, error) {
	return []engine.Summary{{ID: "sha256:i1"}}, nil
}
func (f *fakeEngine) RemoveImage(_ context.Context, id string) error { return f.Remove(nil, id) }
func (f *fakeEngine) NetworkCreate(context.Context, string, bool, map[string]string) (string, error) {
	return "n1", nil
}
func (f *fakeEngine) NetworkGateway(context.Context, string) (string, error) {
	return "172.18.0.1", nil
}
func (f *fakeEngine) Networks(context.Context, string) ([]engine.Summary, error) {
	return []engine.Summary{{ID: "n1"}}, nil
}
func (f *fakeEngine) NetworkRemove(_ context.Context, id string) error { return f.Remove(nil, id) }
func (f *fakeEngine) CopyFrom(context.Context, string, string, io.Writer, int64) (int64, error) {
	return 0, nil
}
func (f *fakeEngine) CopyTo(context.Context, string, string, io.Reader) error { return nil }
func (f *fakeEngine) Changes(context.Context, string) ([]engine.Change, error) {
	return nil, nil
}
func (f *fakeEngine) Commit(context.Context, string, map[string]string) (string, error) {
	return "sha256:i1", nil
}
func (f *fakeEngine) ImageExists(context.Context, string) (bool, error) { return true, nil }
func (f *fakeEngine) Pull(context.Context, string) error                { return nil }

// Verifies: spec 004 AC-5
func TestRunTimeoutKills(t *testing.T) {
	f := &fakeEngine{waitBlock: true, exit: 137}
	r, err := Run(context.Background(), f, Hardened(RoleRun, "run_x", "img", nil, "none"), 50*time.Millisecond, 1024, false)
	if err != nil || !r.TimedOut || !f.killed || r.ExitCode != 137 {
		t.Fatalf("%+v %v killed=%v", r, err, f.killed)
	}
	if len(f.removed) != 1 {
		t.Fatalf("container not removed: %v", f.removed)
	}
}

// Verifies: spec 004 AC-4 (Run refuses before creating anything)
func TestRunRefusesUnsafe(t *testing.T) {
	f := &fakeEngine{}
	cfg := Hardened(RoleRun, "run_x", "img", nil, "none")
	cfg.HostConfig.Privileged = true
	if _, err := Run(context.Background(), f, cfg, time.Second, 1, false); !errors.Is(err, ErrUnsafe) || len(f.created) != 0 {
		t.Fatalf("%v created=%d", err, len(f.created))
	}
}

// Verifies: spec 004 AC-6 (never fails open)
func TestAnalyzeFailures(t *testing.T) {
	good := `{"schema":1,"kind":"npm","entries":1,"bytes":1,"manifest":{"dependencies":[],"dependency_count":0},"findings":[],"skipped":[]}`
	cases := []struct {
		name string
		f    *fakeEngine
		fail string
	}{
		{"ok", &fakeEngine{out: engine.Output{Stdout: []byte(good)}}, ""},
		{"exit", &fakeEngine{exit: 2, out: engine.Output{Stderr: []byte("boom")}}, "exited with status 2"},
		{"garbage", &fakeEngine{out: engine.Output{Stdout: []byte("{")}}, "analyzer output"},
		{"truncated", &fakeEngine{out: engine.Output{Stdout: []byte(good), Truncated: true}}, "larger than"},
		{"wrong kind", &fakeEngine{out: engine.Output{Stdout: []byte(strings.Replace(good, `"npm"`, `"dir"`, 1))}}, "reported kind"},
		{"timeout", &fakeEngine{waitBlock: true}, "timed out"},
	}
	for _, c := range cases {
		o := Analyze(context.Background(), c.f, "img", "run_x", "/tmp/artifact", "npm", 50*time.Millisecond)
		if c.fail == "" {
			if len(o.Findings) != 0 {
				t.Errorf("%s: %+v", c.name, o.Findings)
			}
			cfg := c.f.created[0]
			if cfg.HostConfig.NetworkMode != "none" || !cfg.HostConfig.ReadonlyRootfs || len(cfg.HostConfig.Binds) != 1 || cfg.HostConfig.Binds[0] != "/tmp/artifact:/in/artifact:ro" {
				t.Errorf("analyzer config %+v", cfg.HostConfig)
			}
			continue
		}
		if len(o.Findings) != 1 || o.Findings[0].Check != "analyzer.failed" || o.Findings[0].Severity != "high" || !strings.Contains(o.Findings[0].Detail, c.fail) {
			t.Errorf("%s: %+v", c.name, o.Findings)
		}
	}
}

// Verifies: spec 004 AC-7
func TestGCRemovesContainersAndImages(t *testing.T) {
	f := &fakeEngine{listed: []engine.Summary{{ID: "a"}, {ID: "b"}}}
	n, err := GC(context.Background(), f)
	if err != nil || n != 4 || strings.Join(f.removed, ",") != "a,b,sha256:i1,n1" {
		t.Fatalf("%d %v %v", n, err, f.removed)
	}
}
