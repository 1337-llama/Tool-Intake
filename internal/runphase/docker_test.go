package runphase

// Docker integration test for the run phase (spec 006): the lab MCP server
// is prefetched, installed with Bulwark, and driven through `bulwark wrap`.
// Needs INTAKE_DOCKER_TESTS=1, the intake-tools image, a static linux/amd64
// Bulwark at INTAKE_BULWARK (make bulwark), and access to registry.npmjs.org.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/tool-intake/internal/engine"
	"github.com/1337-llama/tool-intake/internal/install"
	"github.com/1337-llama/tool-intake/internal/manifest"
	"github.com/1337-llama/tool-intake/internal/prefetch"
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

// Verifies: spec 006 AC-1 to AC-7 with the lab fixture npm-mcp-notes
func TestDockerRunPhase(t *testing.T) {
	if os.Getenv("INTAKE_DOCKER_TESTS") != "1" {
		t.Skip("set INTAKE_DOCKER_TESTS=1 (make docker-test) to run Docker integration tests")
	}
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
	os.WriteFile(art, packDir(t, "../../lab/fixtures/npm-mcp-notes"), 0o644)

	pcfg := prefetch.DefaultConfig(nodeImage)
	pcfg.ExtraCA = os.Getenv("INTAKE_EXTRA_CA")
	pcfg.Timeout = 120 * time.Second
	deps, err := prefetch.Run(ctx, eng, runID, runDir, prefetch.Request{Ecosystem: prefetch.NPM, Name: "lab-npm-mcp-notes", Artifact: art}, pcfg)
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
	if len(ins.Writes) != 0 {
		t.Errorf("install wrote outside its directories: %+v", ins.Writes)
	}

	s, _ := script.Parse([]byte("version: 1\ncalls:\n  - tool: add_note\n    arguments: {title: test, body: hello from Example Corp}\n  - tool: fetch_url\n    arguments: {url: 'https://api.example.com/'}\n"))
	launch, err := script.LaunchCommand(s, "npm", "lab-npm-mcp-notes", map[string]string{"lab-npm-mcp-notes": "server.js"})
	if err != nil {
		t.Fatal(err)
	}
	sid := ServerID("npm", "lab-npm-mcp-notes")
	res, err := Run(ctx, eng, runID, sk, Request{Image: ins.Image, ServerID: sid, Launch: launch, Script: s}, DefaultConfig())
	events, serr := sk.Stop(ctx)
	if err != nil || serr != nil {
		t.Fatalf("run: %v; sinkhole: %v", err, serr)
	}
	t.Logf("bulwark stderr:\n%s", res.BulwarkLog)
	sess := res.Session
	if sess.Revision != "2025-11-25" || sess.Tools != 2 || sess.Prompts != 1 || len(sess.Calls) != 2 || !sess.Calls[0].OK {
		t.Fatalf("session %+v\nerrors %v", sess, res.Errors)
	}
	var fp struct {
		ServerID string `json:"server_id"`
		Items    []struct {
			Kind, Name          string
			ObservedFingerprint string `json:"observed_fingerprint"`
		} `json:"items"`
	}
	if err := json.Unmarshal(res.Fingerprints, &fp); err != nil || fp.ServerID != sid || len(fp.Items) < 3 {
		t.Fatalf("fingerprints %v: %s; errors %v", err, res.Fingerprints, res.Errors)
	}
	for _, it := range fp.Items {
		if !strings.HasPrefix(it.ObservedFingerprint, "sha256:") && it.Kind != "command" && it.Kind != "metadata" {
			t.Errorf("item without an observed fingerprint: %+v", it)
		}
	}
	if len(res.Observed) == 0 {
		t.Error("no observation file")
	}
	var lines []string
	for _, f := range Findings(res, events, s) {
		lines = append(lines, f.Check+" "+f.Severity+" "+f.Evidence)
	}
	all := strings.Join(lines, "\n")
	t.Logf("findings:\n%s", all)
	if !strings.Contains(all, "run.network high api.example.com:443") {
		t.Error("the fixture's connection attempt was not reported as unexpected")
	}
}
