// Package install runs the install phase in container C3 (DESIGN.md §4.2,
// §5.4, decision 14, spec 005): the package manager installs the subject
// offline from the prefetched dependency set, with package scripts
// enabled, inside the sinkhole's namespace. Intake records the file
// changes (docker diff), the processes (cgroup polling from the host), and
// the network attempts (sinkhole log), then commits the container to the
// run-local image I1 that the run phase starts from.
package install

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/1337-llama/tool-intake/internal/engine"
	"github.com/1337-llama/tool-intake/internal/prefetch"
	"github.com/1337-llama/tool-intake/internal/procwatch"
	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/sandbox"
	"github.com/1337-llama/tool-intake/internal/sinkhole"
)

// Paths the install is expected to write; changes under them (and their
// parent directories) are not findings.
var Workdirs = []string{"/tmp/out", "/tmp/venv", "/tmp/.npm", "/tmp/.cache"}

// Config holds the phase settings.
type Config struct {
	Image    string        // runtime image, the same as C0's
	Timeout  time.Duration // §5.7: 60 s
	Interval time.Duration // process polling interval
	// MaxDisk caps C3's writable layer (0: no watchdog); DiskInterval is
	// how often it is measured (spec 013, T-16).
	MaxDisk      int64
	DiskInterval time.Duration
}

// DefaultConfig returns the §5.7 defaults.
func DefaultConfig(image string) Config {
	return Config{Image: image, Timeout: 60 * time.Second, Interval: procwatch.DefaultInterval,
		MaxDisk: DefaultMaxDisk, DiskInterval: DefaultDiskInterval}
}

// Request names what to install.
type Request struct {
	Ecosystem string // prefetch.NPM or prefetch.PyPI
	File      string // PyPI file name
	Sdist     bool
	Artifact  string // host path of the verified artifact
	Deps      *prefetch.Result
	// Bulwark is the host path of the pinned bulwark binary (static,
	// linux/amd64). It is copied in as root-owned BulwarkPath before the
	// install, so it is part of I1 and the subject (uid 65534) can't
	// replace it.
	Bulwark string
}

// BulwarkPath is where the run phase finds Bulwark.
const BulwarkPath = "/opt/intake/bulwark"

// Result is what the install phase observed.
type Result struct {
	ExitCode  int
	TimedOut  bool
	Output    string           // stderr tail
	Writes    []engine.Change  // changes outside Workdirs
	Procs     []procwatch.Proc // processes seen
	Recording string           // how processes were recorded, for the report
	Image     string           // I1
	// Disk watchdog: the limit, whether it stopped the install, the
	// largest writable-layer size seen, and how the layer was measured.
	DiskLimit    int64
	DiskLimitHit bool
	DiskPeak     int64
	DiskWatch    string
	Start        time.Time
	End          time.Time
}

// npmScript installs from the lockfile with the prefetched cache, offline,
// scripts on: this is the observed install.
const npmScript = `set -eu
# intake-install
cd /tmp/out
npm ci --offline --no-audit --no-fund --cache /tmp/out/cache
`

// pipScript installs every hashed wheel from the lock, offline.
const pipScript = `set -eu
# intake-install
python -m venv /tmp/venv
/tmp/venv/bin/pip install --no-index --find-links /tmp/out/wheels --require-hashes -r /tmp/out/requirements.lock
`

// pipSdistScript installs the locked wheels (dependencies and the build
// backend), then builds and installs the subject sdist without network.
const pipSdistScript = pipScript + `/tmp/venv/bin/pip install --no-index --find-links /tmp/out/wheels --no-build-isolation --no-deps "$SUBJECT"
`

// Run executes C3 in the sinkhole's namespace and commits it to I1.
func Run(ctx context.Context, eng sandbox.Engine, runID string, sk *sandbox.Sinkhole, req Request, cfg Config) (*Result, error) {
	res := &Result{}
	if req.Deps == nil || req.Deps.DepsTar == "" {
		return res, fmt.Errorf("install: no prefetched dependency set")
	}
	var script string
	// NODE_DISABLE_COMPILE_CACHE keeps Node's own cache files out of the
	// diff, so every write outside the install directories is the subject's.
	env := []string{"PIP_DISABLE_PIP_VERSION_CHECK=1", "PIP_NO_INPUT=1", "npm_config_update_notifier=false", "NODE_DISABLE_COMPILE_CACHE=1"}
	artifactIn := prefetch.NPMSubject
	switch req.Ecosystem {
	case prefetch.NPM:
		script = npmScript
	case prefetch.PyPI:
		artifactIn = "/in/" + req.File
		env = append(env, "SUBJECT="+artifactIn)
		script = pipScript
		if req.Sdist {
			script = pipSdistScript
		}
	default:
		return res, fmt.Errorf("install: unknown ecosystem %q", req.Ecosystem)
	}
	c := sandbox.Hardened(sandbox.RoleInstall, runID, cfg.Image, []string{"sh", "-c", script}, sk.NetworkMode())
	c.Env = append(c.Env, env...)
	abs, err := filepath.Abs(req.Artifact)
	if err != nil {
		return res, err
	}
	c.HostConfig.Binds = []string{abs + ":" + artifactIn + ":ro"}
	id, err := sandbox.Create(ctx, eng, c)
	if err != nil {
		return res, err
	}
	defer eng.Remove(context.WithoutCancel(ctx), id)

	// The dependency set goes in through the engine, which extracts it
	// inside the container; the host never unpacks it.
	f, err := os.Open(req.Deps.DepsTar)
	if err != nil {
		return res, err
	}
	err = eng.CopyTo(ctx, id, "/tmp", f)
	f.Close()
	if err != nil {
		return res, fmt.Errorf("install: copy dependency set: %w", err)
	}
	if req.Bulwark != "" {
		b, err := os.ReadFile(req.Bulwark)
		if err != nil {
			return res, err
		}
		t, err := RootTar([]TarEntry{{Name: "opt/intake/", Dir: true}, {Name: strings.TrimPrefix(BulwarkPath, "/"), Mode: 0o755, Data: b}})
		if err != nil {
			return res, err
		}
		if err := eng.CopyTo(ctx, id, "/", bytes.NewReader(t)); err != nil {
			return res, fmt.Errorf("install: copy bulwark: %w", err)
		}
	}
	if req.Ecosystem == prefetch.PyPI {
		t, err := prefetch.TarFiles(map[string][]byte{"out/" + prefetch.PipLock: req.Deps.Lock})
		if err != nil {
			return res, err
		}
		if err := eng.CopyTo(ctx, id, "/tmp", strings.NewReader(string(t))); err != nil {
			return res, err
		}
	}

	var w *procwatch.Watcher
	var dw *diskWatch
	res.Recording = "not recorded"
	res.DiskLimit = cfg.MaxDisk
	res.DiskWatch = "not measured"
	res.Start = time.Now()
	r, err := sandbox.StartHook(ctx, eng, id, cfg.Timeout, 64<<10, func() {
		if sz, ok := eng.(sizer); ok && cfg.MaxDisk > 0 {
			dw = watchDisk(ctx, sz, id, cfg.MaxDisk, cfg.DiskInterval, func() { eng.Kill(context.WithoutCancel(ctx), id) })
			res.DiskWatch = fmt.Sprintf("writable layer measured every %s, limit %d MiB", cfg.DiskInterval, cfg.MaxDisk>>20)
		}
		dir, err := procwatch.CgroupDir(id)
		if err != nil {
			res.Recording = "not recorded: " + err.Error()
			return
		}
		w = procwatch.Watch(dir, cfg.Interval)
		res.Recording = fmt.Sprintf("cgroup polling every %d ms; shorter-lived processes can be missed", cfg.Interval.Milliseconds())
	})
	res.End = time.Now()
	if dw != nil {
		var errs string
		res.DiskLimitHit, res.DiskPeak, errs = dw.stop()
		if errs != "" {
			res.DiskWatch += "; measurement failed: " + errs
		}
	}
	if w != nil {
		var capped bool
		res.Procs, capped = w.Stop()
		if capped {
			res.Recording += fmt.Sprintf("; capped at %d processes", procwatch.MaxProcs)
		}
	}
	if err != nil {
		return res, err
	}
	res.ExitCode, res.TimedOut = r.ExitCode, r.TimedOut
	res.Output = string(r.Output.Stderr)
	if len(res.Output) > 2000 {
		res.Output = res.Output[len(res.Output)-2000:]
	}
	changes, err := eng.Changes(ctx, id)
	if err != nil {
		return res, fmt.Errorf("install: docker diff: %w", err)
	}
	res.Writes = OutsideWorkdirs(changes, artifactIn, path.Dir(BulwarkPath))
	if res.ExitCode == 0 && !res.TimedOut && !res.DiskLimitHit {
		img, err := eng.Commit(ctx, id, map[string]string{sandbox.LabelRun: runID, sandbox.LabelRole: "install-image"})
		if err != nil {
			return res, fmt.Errorf("install: commit: %w", err)
		}
		res.Image = img
	}
	return res, nil
}

// OutsideWorkdirs drops changes under the expected install directories,
// the directories that contain them, and the read-only bind mounts (which
// the diff lists as added mount points).
func OutsideWorkdirs(changes []engine.Change, mounts ...string) []engine.Change {
	var out []engine.Change
	dirs := append(append([]string(nil), Workdirs...), mounts...)
	for _, c := range changes {
		p := path.Clean(c.Path)
		skip := false
		for _, w := range dirs {
			if p == w || strings.HasPrefix(p, w+"/") || strings.HasPrefix(w, p+"/") {
				skip = true
				break
			}
		}
		if !skip {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// Package-manager and interpreter processes expected in every install;
// anything else is listed as a low finding.
var expected = map[string]bool{
	"npm": true, "npm ci": true, "node": true, "sh": true, "python": true, "python3": true,
	"pip": true, "pip3": true, "MainThread": true,
}

const maxListed = 50

// Findings turns the observation into report findings (FR-006). Network
// attempts during install are high (verdict block, §5.10); writes outside
// the install directories are medium; a failed install is medium; extra
// processes are low.
func Findings(res *Result, events []sinkhole.Event) []report.Finding {
	var fs []report.Finding
	add := func(check, sev, detail, evidence string) {
		fs = append(fs, report.Finding{Check: check, Phase: "install", Severity: sev, Detail: detail, Evidence: evidence})
	}
	if res.DiskLimitHit {
		add("install.limit", report.SeverityMedium, fmt.Sprintf("install stopped: it wrote more than %d MiB to the container's file system (T-16)", res.DiskLimit>>20), fmt.Sprintf("%d MiB seen", res.DiskPeak>>20))
	} else if res.TimedOut {
		add("install.failed", report.SeverityMedium, "install timed out", "")
	} else if res.ExitCode != 0 {
		add("install.failed", report.SeverityMedium, fmt.Sprintf("install exited with status %d", res.ExitCode), res.Output)
	}
	for _, e := range sinkhole.InWindow(events, res.Start, res.End) {
		dst := e.OrigDst
		if e.OrigPort != 0 {
			dst = fmt.Sprintf("%s:%d", e.OrigDst, e.OrigPort)
		}
		switch e.Proto {
		case sinkhole.ProtoDNS:
			add("install.network", report.SeverityHigh, "DNS lookup during install", e.QType+" "+e.Name)
		case sinkhole.ProtoTCP:
			ev := dst
			if e.Name != "" {
				ev = e.Name + " (" + dst + ")"
			}
			add("install.network", report.SeverityHigh, "TCP connection attempt during install", ev)
		case sinkhole.ProtoUDP:
			add("install.network", report.SeverityHigh, "UDP datagram during install", fmt.Sprintf("%d bytes", e.BytesIn))
		case sinkhole.ProtoLimit:
			add("install.network", report.SeverityHigh, e.Detail, "")
		}
	}
	for i, w := range res.Writes {
		if i == maxListed {
			add("install.fs_write", report.SeverityMedium, fmt.Sprintf("%d more changes outside the install directories not listed", len(res.Writes)-maxListed), "")
			break
		}
		kind := [...]string{"modified", "added", "deleted"}[min(max(w.Kind, 0), 2)]
		add("install.fs_write", report.SeverityMedium, "file "+kind+" outside the install directories", w.Path)
	}
	listed := map[string]bool{}
	for _, p := range res.Procs {
		cmd := p.Cmdline
		if cmd == "" {
			cmd = p.Comm
		}
		if expected[p.Comm] && !strings.Contains(cmd, " -c ") || listed[cmd] || strings.Contains(cmd, "# intake-install") {
			continue
		}
		if len(listed) == maxListed {
			add("install.process", report.SeverityLow, "more processes not listed", "")
			break
		}
		listed[cmd] = true
		add("install.process", report.SeverityLow, "process during install: "+p.Comm, cmd)
	}
	return fs
}

// TarEntry is one entry of RootTar.
type TarEntry struct {
	Name string
	Dir  bool
	Mode int64
	Data []byte
}

// RootTar builds a tar of root-owned entries (directories 0755).
func RootTar(entries []TarEntry) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		h := &tar.Header{Name: e.Name, Mode: e.Mode, Size: int64(len(e.Data)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)}
		if e.Dir {
			h.Typeflag, h.Mode, h.Size = tar.TypeDir, 0o755, 0
		}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if !e.Dir {
			if _, err := tw.Write(e.Data); err != nil {
				return nil, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
