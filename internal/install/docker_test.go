package install

// Docker integration test for prefetch (C0) and install (C3), spec 005.
// Needs a local Docker Engine, the intake-tools image, network access to
// registry.npmjs.org, and INTAKE_DOCKER_TESTS=1 (make docker-test).
// Behind a TLS-intercepting proxy, set INTAKE_EXTRA_CA to its CA bundle.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/tool-intake/internal/engine"
	"github.com/1337-llama/tool-intake/internal/manifest"
	"github.com/1337-llama/tool-intake/internal/prefetch"
	"github.com/1337-llama/tool-intake/internal/procwatch"
	"github.com/1337-llama/tool-intake/internal/sandbox"
)

const nodeImage = "node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070"

// packDir builds an npm-style tarball (entries under package/).
func packDir(t *testing.T, dir string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		tw.WriteHeader(&tar.Header{Name: "package/" + e.Name(), Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)})
		tw.Write(b)
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// Verifies: spec 005 AC-1 to AC-8 with the lab fixture npm-postinstall-beacon
func TestDockerPrefetchAndInstall(t *testing.T) {
	if os.Getenv("INTAKE_DOCKER_TESTS") != "1" {
		t.Skip("set INTAKE_DOCKER_TESTS=1 (make docker-test) to run Docker integration tests")
	}
	img := os.Getenv("INTAKE_TOOLS_IMAGE")
	if img == "" {
		img = "intake-tools:dev"
	}
	sock, err := engine.SocketFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	eng := engine.New(sock)
	ctx := context.Background()
	runID, _ := manifest.NewRunID(time.Now(), rand.Reader)
	t.Cleanup(func() {
		sandbox.Cleanup(context.Background(), eng, runID)
		for _, l := range []func(context.Context, string) ([]engine.Summary, error){eng.Containers, eng.Images, eng.Networks} {
			if left, _ := l(context.Background(), sandbox.LabelRun+"="+runID); len(left) != 0 {
				t.Errorf("left after cleanup: %v", left)
			}
		}
	})
	runDir := t.TempDir()
	art := filepath.Join(runDir, "artifact.tgz")
	os.WriteFile(art, packDir(t, "../../lab/fixtures/npm-postinstall-beacon"), 0o644)

	pcfg := prefetch.DefaultConfig(nodeImage)
	pcfg.ExtraCA = os.Getenv("INTAKE_EXTRA_CA")
	pcfg.Timeout = 120 * time.Second // first pulls and cold caches in CI
	deps, err := prefetch.Run(ctx, eng, runID, runDir, prefetch.Request{Ecosystem: prefetch.NPM, Name: "lab-npm-postinstall-beacon", Artifact: art}, pcfg)
	if err != nil {
		t.Fatalf("prefetch: %v\n%s\nproxy log: %+v", err, deps.Output, deps.Proxy)
	}
	if deps.Count != 1 || !strings.Contains(string(deps.Lock), "is-number-7.0.0.tgz") {
		t.Fatalf("lock count %d:\n%s", deps.Count, deps.Lock)
	}
	for _, r := range deps.Proxy {
		if !r.Allowed || r.Target != "registry.npmjs.org:443" {
			t.Errorf("unexpected proxy request %+v", r)
		}
	}

	sk, err := sandbox.StartSinkhole(ctx, eng, img, runID, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(ctx, eng, runID, sk, Request{Ecosystem: prefetch.NPM, Artifact: art, Deps: deps}, DefaultConfig(nodeImage))
	events, serr := sk.Stop(ctx)
	if err != nil || serr != nil {
		t.Fatalf("install: %v; sinkhole: %v", err, serr)
	}
	if res.ExitCode != 0 || res.Image == "" {
		t.Fatalf("install exit %d image %q\n%s", res.ExitCode, res.Image, res.Output)
	}
	var lines []string
	for _, f := range Findings(res, events) {
		lines = append(lines, f.Check+" "+f.Severity+" "+f.Evidence)
	}
	all := strings.Join(lines, "\n")
	t.Logf("findings:\n%s\nrecording: %s", all, res.Recording)
	for _, want := range []string{
		"install.network high 203.0.113.9:443",
		"install.network high A beacon.example",
		"install.fs_write medium /tmp/lab-beacon-marker",
		"sleep 0.3", // the fixture's child process
		"install.process low",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing finding %q", want)
		}
	}
}

// Verifies: spec 005 AC-8 (measures the polling miss rate, DESIGN.md §5.8)
func TestDockerProcessMissRate(t *testing.T) {
	if os.Getenv("INTAKE_DOCKER_TESTS") != "1" {
		t.Skip("set INTAKE_DOCKER_TESTS=1 (make docker-test) to run Docker integration tests")
	}
	sock, _ := engine.SocketFromEnv()
	eng := engine.New(sock)
	ctx := context.Background()
	runID, _ := manifest.NewRunID(time.Now(), rand.Reader)
	defer sandbox.Cleanup(context.Background(), eng, runID)
	const n = 40
	lifetimes := []string{"0.005", "0.02", "0.05", "0.1"}
	script := "sleep 0.2\nfor l in " + strings.Join(lifetimes, " ") + "; do i=0; while [ $i -lt 40 ]; do sleep $l; i=$((i+1)); done; done\n"
	cfg := sandbox.Hardened(sandbox.RoleRun, runID, "alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab", []string{"sh", "-c", script}, "none")
	id, err := sandbox.Create(ctx, eng, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var w *procwatch.Watcher
	r, err := sandbox.StartHook(ctx, eng, id, 60*time.Second, 1<<10, func() {
		dir, err := procwatch.CgroupDir(id)
		if err != nil {
			t.Skip("process recording unavailable here: ", err)
		}
		w = procwatch.Watch(dir, procwatch.DefaultInterval)
	})
	if err != nil || r.ExitCode != 0 {
		t.Fatalf("%v %+v", err, r)
	}
	procs, _ := w.Stop()
	seen := map[string]int{}
	for _, p := range procs {
		if p.Comm == "sleep" {
			seen[p.Cmdline]++
		}
	}
	for _, l := range lifetimes {
		got := seen["sleep "+l]
		t.Logf("lifetime %5s s: recorded %2d of %d (%.0f%%)", l, got, n, 100*float64(got)/n)
	}
	if got := seen["sleep 0.1"]; got < n*95/100 {
		t.Errorf("100 ms processes: recorded %d of %d; want at least 95%%", got, n)
	}
}

// Verifies: spec 013 AC-1 to AC-4 (the disk watchdog stops a filling
// install; T-16)
func TestDockerDiskWatchdog(t *testing.T) {
	if os.Getenv("INTAKE_DOCKER_TESTS") != "1" {
		t.Skip("set INTAKE_DOCKER_TESTS=1 (make docker-test) to run Docker integration tests")
	}
	img := os.Getenv("INTAKE_TOOLS_IMAGE")
	if img == "" {
		img = "intake-tools:dev"
	}
	sock, _ := engine.SocketFromEnv()
	eng := engine.New(sock)
	ctx := context.Background()
	runID, _ := manifest.NewRunID(time.Now(), rand.Reader)
	defer sandbox.Cleanup(context.Background(), eng, runID)
	runDir := t.TempDir()
	art := filepath.Join(runDir, "artifact.tgz")
	os.WriteFile(art, packDir(t, "../../lab/fixtures/npm-disk-filler"), 0o644)
	pcfg := prefetch.DefaultConfig(nodeImage)
	pcfg.ExtraCA = os.Getenv("INTAKE_EXTRA_CA")
	pcfg.Timeout = 120 * time.Second
	deps, err := prefetch.Run(ctx, eng, runID, runDir, prefetch.Request{Ecosystem: prefetch.NPM, Name: "lab-npm-disk-filler", Artifact: art}, pcfg)
	if err != nil {
		t.Fatalf("prefetch: %v\n%s", err, deps.Output)
	}
	sk, err := sandbox.StartSinkhole(ctx, eng, img, runID, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sk.Stop(ctx)
	cfg := DefaultConfig(nodeImage)
	cfg.MaxDisk, cfg.DiskInterval = 64<<20, 200*time.Millisecond
	start := time.Now()
	res, err := Run(ctx, eng, runID, sk, Request{Ecosystem: prefetch.NPM, Artifact: art, Deps: deps}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("stopped after %s; peak %d MiB; %s", time.Since(start).Round(time.Millisecond), res.DiskPeak>>20, res.DiskWatch)
	if !res.DiskLimitHit || res.Image != "" || res.TimedOut || time.Since(start) > 20*time.Second {
		t.Fatalf("watchdog did not stop the install: %+v", res)
	}
	fs := Findings(res, nil)
	if len(fs) == 0 || fs[0].Check != "install.limit" {
		t.Fatalf("findings %+v", fs)
	}
}
