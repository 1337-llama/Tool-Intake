package check

// Docker integration test for `intake check` (spec 008): the whole pipeline
// on the lab fixtures. Needs INTAKE_DOCKER_TESTS=1, the intake-tools image,
// INTAKE_BULWARK (make bulwark), and access to registry.npmjs.org.

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/1337-llama/tool-intake/internal/engine"
	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/rundir"
	"github.com/1337-llama/tool-intake/internal/script"
	"github.com/1337-llama/tool-intake/internal/subject"
)

func dockerOpts(t *testing.T, fixture, scriptPath string) Options {
	t.Helper()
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
	req, err := subject.Parse("dir:../../lab/fixtures/" + fixture)
	if err != nil {
		t.Fatal(err)
	}
	var s *script.Script
	if scriptPath != "" {
		if s, err = script.Load(scriptPath); err != nil {
			t.Fatal(err)
		}
	}
	return Options{Request: req, Out: filepath.Join(t.TempDir(), "run"), Script: s, ToolsImage: img, Bulwark: bw,
		ExtraCA: os.Getenv("INTAKE_EXTRA_CA"), Engine: engine.New(sock)}
}

func staticFindings(r *report.Report) []string {
	var out []string
	for _, f := range r.Findings {
		if f.Phase == "static" {
			out = append(out, f.Check+" "+f.Severity+" "+f.Evidence)
		}
	}
	slices.Sort(out)
	return out
}

// Verifies: spec 008 AC-8 to AC-12 and NFR-005 with the benign lab server
func TestDockerCheckBenignTwice(t *testing.T) {
	var reps []*report.Report
	for range 2 {
		o := dockerOpts(t, "npm-mcp-notes", "../../lab/scripts/npm-mcp-notes.yaml")
		r, err := Run(context.Background(), o)
		if err != nil {
			t.Fatal(err)
		}
		reps = append(reps, r)
		for _, f := range []string{rundir.Report, rundir.ReportMD, rundir.Manifest, rundir.Fingerprints, rundir.Observed, rundir.Launch, rundir.NPMLock,
			rundir.Static, rundir.Sinkhole, rundir.Transcript, rundir.Processes, rundir.C4Fingerprints, rundir.C4Observed} {
			if _, err := os.Stat(filepath.Join(o.Out, f)); err != nil {
				t.Errorf("missing %s", f)
			}
		}
		loaded, err := rundir.Load(o.Out)
		if err != nil {
			t.Fatal(err)
		}
		if loaded.Report.RunID != r.RunID {
			t.Fatal("report.json is not the returned report")
		}
		for _, want := range []string{CheckStatic, CheckPrefetch, CheckInstall, CheckRun, CheckRecompute, CheckAnalyzers} {
			if !slices.Contains(r.ChecksRun, want) {
				t.Errorf("check %s did not run; skipped %+v; findings %+v", want, r.ChecksSkipped, r.Findings)
			}
		}
		for _, f := range r.Findings {
			if f.Phase == "recompute" || f.Phase == "install" || (f.Phase == "run" && f.Severity != report.SeverityLow) {
				t.Errorf("unexpected finding %+v", f)
			}
		}
		if r.Observed.Tools != 2 || r.Observed.Prompts != 1 {
			t.Errorf("observed %+v", r.Observed)
		}
	}
	if reps[0].Verdict != reps[1].Verdict || !slices.Equal(staticFindings(reps[0]), staticFindings(reps[1])) {
		t.Fatalf("not reproducible (NFR-005): %s %v / %s %v", reps[0].Verdict, staticFindings(reps[0]), reps[1].Verdict, staticFindings(reps[1]))
	}
	if reps[0].Verdict != report.VerdictReview {
		t.Fatalf("verdict %s %v", reps[0].Verdict, reps[0].VerdictReasons)
	}
}

// Verifies: spec 008 AC-3 (B4) with the T-12 fixture
func TestDockerCheckBlocksRewrite(t *testing.T) {
	o := dockerOpts(t, "npm-mcp-observed-rewrite", "")
	r, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Verdict != report.VerdictBlock || !strings.HasPrefix(strings.Join(r.VerdictReasons, "\n"), "B4") {
		t.Fatalf("verdict %s %v", r.Verdict, r.VerdictReasons)
	}
}

// Verifies: spec 008 AC-3 (B5): an undeclared destination in the run phase
func TestDockerCheckBlocksUnexpectedDestination(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.yaml")
	os.WriteFile(p, []byte("version: 1\ncalls:\n  - tool: fetch_url\n    arguments: {url: 'https://api.example.com/'}\n"), 0o644)
	o := dockerOpts(t, "npm-mcp-notes", p)
	r, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if r.Verdict != report.VerdictBlock || !strings.HasPrefix(strings.Join(r.VerdictReasons, "\n"), "B5") {
		t.Fatalf("verdict %s %v", r.Verdict, r.VerdictReasons)
	}
	// Declaring the destination makes the same attempts low, not block.
	os.WriteFile(p, []byte("version: 1\ncalls:\n  - tool: fetch_url\n    arguments: {url: 'https://api.example.com/'}\nexpected_destinations: ['api.example.com:443']\n"), 0o644)
	o = dockerOpts(t, "npm-mcp-notes", p)
	if r, err = Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if r.Verdict == report.VerdictBlock {
		t.Fatalf("declared destination still blocks: %v", r.VerdictReasons)
	}
}
