package recompute

// Docker integration test for the recompute (spec 007): each lab server is
// prefetched, installed, run under `bulwark wrap` in C4, and recomputed in
// C5 from the transcript. The benign server must match; the T-12 fixture,
// which rewrites Bulwark's observation inside C4, must not.
// Needs INTAKE_DOCKER_TESTS=1, the intake-tools image, INTAKE_BULWARK
// (make bulwark), and access to registry.npmjs.org.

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
	"github.com/1337-llama/tool-intake/internal/install"
	"github.com/1337-llama/tool-intake/internal/manifest"
	"github.com/1337-llama/tool-intake/internal/prefetch"
	"github.com/1337-llama/tool-intake/internal/runphase"
	"github.com/1337-llama/tool-intake/internal/sandbox"
	"github.com/1337-llama/tool-intake/internal/script"
)

const nodeImage = "node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070"

func packDir(t *testing.T, dir string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		tw.WriteHeader(&tar.Header{Name: "package/" + e.Name(), Mode: 0o755, Size: int64(len(b)), Typeflag: tar.TypeReg, ModTime: time.Unix(0, 0)})
		tw.Write(b)
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// intake runs C0, C3, C4, and C5 for one lab fixture and returns the
// recompute findings as "check severity" lines.
func intake(t *testing.T, fixture, scriptYAML string) string {
	bw := os.Getenv("INTAKE_BULWARK")
	if bw == "" {
		t.Fatal("INTAKE_BULWARK must name a static linux/amd64 bulwark binary (make bulwark)")
	}
	img := os.Getenv("INTAKE_TOOLS_IMAGE")
	if img == "" {
		img = "intake-tools:dev"
	}
	sock, _ := engine.SocketFromEnv()
	eng := engine.New(sock)
	ctx := context.Background()
	runID, _ := manifest.NewRunID(time.Now(), rand.Reader)
	t.Cleanup(func() { sandbox.Cleanup(context.Background(), eng, runID) })
	runDir := t.TempDir()
	art := filepath.Join(runDir, "artifact.tgz")
	os.WriteFile(art, packDir(t, "../../lab/fixtures/"+fixture), 0o644)
	name := "lab-" + fixture

	pcfg := prefetch.DefaultConfig(nodeImage)
	pcfg.ExtraCA = os.Getenv("INTAKE_EXTRA_CA")
	pcfg.Timeout = 120 * time.Second
	deps, err := prefetch.Run(ctx, eng, runID, runDir, prefetch.Request{Ecosystem: prefetch.NPM, Name: name, Artifact: art}, pcfg)
	if err != nil {
		t.Fatalf("prefetch: %v\n%s", err, deps.Output)
	}
	sk, err := sandbox.StartSinkhole(ctx, eng, img, runID, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ins, err := install.Run(ctx, eng, runID, sk, install.Request{Ecosystem: prefetch.NPM, Artifact: art, Deps: deps, Bulwark: bw}, install.DefaultConfig(nodeImage))
	if err != nil || ins.Image == "" {
		sk.Stop(ctx)
		t.Fatalf("install: %v %+v", err, ins)
	}
	s, err := script.Parse([]byte(scriptYAML))
	if err != nil {
		t.Fatal(err)
	}
	launch, _ := script.LaunchCommand(s, "npm", name, map[string]string{name: "server.js"})
	sid := runphase.ServerID("npm", name)
	c4, err := runphase.Run(ctx, eng, runID, sk, runphase.Request{Image: ins.Image, ServerID: sid, Launch: launch, Script: s}, runphase.DefaultConfig())
	sk.Stop(ctx)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(c4.Session.Transcript) == 0 {
		t.Fatalf("no transcript; findings %+v", c4.Session.Findings)
	}
	c5, err := Run(ctx, eng, runID, Request{Image: img, Bulwark: bw, ServerID: sid, Transcript: runphase.Transcript(c4.Session.Transcript), Script: s, WorkDir: runDir}, runphase.DefaultConfig())
	if err == nil {
		t.Logf("C5 bulwark stderr:\n%s", c5.BulwarkLog)
	}
	var lines []string
	for _, f := range Findings(c4, c5, err) {
		lines = append(lines, f.Check+" "+f.Severity)
		t.Logf("%s %s: %s [%s]", f.Check, f.Severity, f.Detail, f.Evidence)
	}
	return strings.Join(lines, "\n")
}

// Verifies: spec 007 AC-1 to AC-6 with the benign lab server
func TestDockerRecomputeMatches(t *testing.T) {
	if os.Getenv("INTAKE_DOCKER_TESTS") != "1" {
		t.Skip("set INTAKE_DOCKER_TESTS=1 (make docker-test) to run Docker integration tests")
	}
	got := intake(t, "npm-mcp-notes", "version: 1\ncalls:\n  - tool: add_note\n    arguments: {title: test, body: hello from Example Corp}\n")
	if got != "" {
		t.Fatalf("benign server: recompute findings\n%s", got)
	}
}

// Verifies: spec 007 AC-7, threat T-12, with the lab fixture that rewrites
// Bulwark's observation inside C4
func TestDockerRecomputeCatchesRewrite(t *testing.T) {
	if os.Getenv("INTAKE_DOCKER_TESTS") != "1" {
		t.Skip("set INTAKE_DOCKER_TESTS=1 (make docker-test) to run Docker integration tests")
	}
	got := intake(t, "npm-mcp-observed-rewrite", "version: 1\n")
	if !strings.Contains(got, "integrity.observation_mismatch high") {
		t.Fatalf("T-12 fixture not caught; findings\n%s", got)
	}
}
