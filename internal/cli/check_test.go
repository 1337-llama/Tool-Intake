package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1337-llama/tool-intake/internal/check"
	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/rundir"
)

func fakeBulwark(t *testing.T) string {
	t.Setenv("INTAKE_BULWARK_UNPINNED", "1")
	p := filepath.Join(t.TempDir(), "bulwark")
	os.WriteFile(p, []byte("x"), 0o755)
	return p
}

// Verifies: spec 008 AC-11 (exit codes)
func TestCheckExitCodes(t *testing.T) {
	defer func(f func(context.Context, check.Options) (*report.Report, error)) { runCheck = f }(runCheck)
	t.Setenv("DOCKER_HOST", "")
	var got check.Options
	verdict := report.VerdictBlock
	runCheck = func(_ context.Context, o check.Options) (*report.Report, error) {
		got = o
		return &report.Report{Verdict: verdict, VerdictReasons: []string{"B2: network attempt during install (F-1)\x1b[2J"}}, nil
	}
	bw := fakeBulwark(t)
	out := filepath.Join(t.TempDir(), "run")
	code, stdout, stderr := run("check", "npm:@example/mcp-notes@1.4.2", "--out", out, "--bulwark", bw, "--catalog", "cat")
	if code != ExitBlock || !strings.Contains(stdout, "BLOCK") || strings.Contains(stdout, "\x1b") {
		t.Fatalf("block: %d %q %q", code, stdout, stderr)
	}
	if got.Request.Name != "@example/mcp-notes" || got.Out != out || got.Catalog != "cat" || got.Bulwark != bw {
		t.Fatalf("options %+v", got)
	}
	verdict = report.VerdictReview
	if code, _, _ := run("check", "--out", out, "--bulwark", bw, "npm:@example/mcp-notes@1.4.2"); code != ExitOK {
		t.Fatalf("review: %d", code)
	}
	for _, args := range [][]string{
		{"check"},
		{"check", "npm:x@^1.0.0", "--bulwark", bw},
		{"check", "npm:x@1.0.0", "npm:y@1.0.0", "--bulwark", bw},
		{"check", "npm:x@1.0.0", "--bulwark", bw, "--script", "/nonexistent.yaml"},
	} {
		if code, _, _ := run(args...); code != ExitUsage {
			t.Errorf("%v: %d, want usage", args, code)
		}
	}
	if code, _, stderr := run("check", "npm:x@1.0.0", "--bulwark", "/nonexistent"); code != ExitError || !strings.Contains(stderr, "make bulwark") {
		t.Errorf("missing bulwark: %d %q", code, stderr)
	}
}

func writeRun(t *testing.T, dir, observed string) {
	t.Helper()
	r := &report.Report{SchemaVersion: 1, RunID: "run_2026-12-18T00-00-00Z_0000", Verdict: "review", Host: report.Host{Isolation: "guaranteed"},
		Subject: report.Subject{Ecosystem: "npm", Name: "@example/mcp-notes", Version: "1.4.2"}, ChecksRun: []string{}, ChecksSkipped: []report.Skipped{}, Limits: []string{}}
	b, _ := json.Marshal(r)
	os.MkdirAll(dir, 0o755)
	rundir.WriteFile(dir, rundir.Report, b)
	rundir.WriteFile(dir, rundir.Observed, []byte(observed))
}

// Verifies: spec 008 AC-6, AC-7 (intake diff)
func TestDiffCommand(t *testing.T) {
	d := t.TempDir()
	writeRun(t, filepath.Join(d, "old"), `{"tools":{"a":{"fingerprint":"1","snapshot":{}}}}`)
	writeRun(t, filepath.Join(d, "new"), `{"tools":{"a":{"fingerprint":"1","snapshot":{}},"b\u001b[31m":{"fingerprint":"2","snapshot":{}}}}`)
	code, out, errs := run("diff", filepath.Join(d, "new"), "--against", filepath.Join(d, "old"))
	if code != ExitOK || !strings.Contains(out, "1 changes") || !strings.Contains(out, `added tool "b`) || strings.Contains(out, "\x1b") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	cat := filepath.Join(d, "catalog")
	writeRun(t, filepath.Join(cat, "npm", "@example", "mcp-notes", "1.4.1"), `{"tools":{}}`)
	code, out, _ = run("diff", filepath.Join(d, "new"), "--catalog", cat)
	if code != ExitOK || !strings.Contains(out, "2 changes") {
		t.Fatalf("catalog: %d %q", code, out)
	}
	if code, _, _ := run("diff", filepath.Join(d, "new")); code != ExitUsage {
		t.Fatalf("no baseline flag: %d", code)
	}
}

// Verifies: spec 012 AC-2 (the Bulwark binary must be the pinned release)
func TestCheckBulwarkPin(t *testing.T) {
	defer func(f func(context.Context, check.Options) (*report.Report, error)) { runCheck = f }(runCheck)
	t.Setenv("DOCKER_HOST", "")
	var got check.Options
	runCheck = func(_ context.Context, o check.Options) (*report.Report, error) {
		got = o
		return &report.Report{Verdict: report.VerdictReview}, nil
	}
	bw := fakeBulwark(t) // sets INTAKE_BULWARK_UNPINNED=1
	out := filepath.Join(t.TempDir(), "run")
	code, _, stderr := run("check", "npm:x@1.0.0", "--out", out, "--bulwark", bw)
	// sha256("x")
	if code != ExitOK || got.BulwarkSHA256 != "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881" || !strings.Contains(stderr, "not the pinned") {
		t.Fatalf("unpinned allowed: %d %q %q", code, got.BulwarkSHA256, stderr)
	}
	t.Setenv("INTAKE_BULWARK_UNPINNED", "")
	got = check.Options{}
	code, _, stderr = run("check", "npm:x@1.0.0", "--out", filepath.Join(t.TempDir(), "run"), "--bulwark", bw)
	if code != ExitError || got.Request.Name != "" || !strings.Contains(stderr, "INTAKE_BULWARK_UNPINNED") {
		t.Fatalf("unpinned refused: %d %q", code, stderr)
	}
}
