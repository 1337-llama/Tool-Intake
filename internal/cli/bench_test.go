package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1337-llama/tool-intake/internal/check"
	"github.com/1337-llama/tool-intake/internal/report"
)

// Verifies: spec 011 AC-3, AC-6 (CLI wiring; the real runs are in the
// bench Docker test)
func TestBench(t *testing.T) {
	defer func(f func(context.Context, check.Options) (*report.Report, error)) { runCheck = f }(runCheck)
	t.Setenv("DOCKER_HOST", "")
	corpus := filepath.Join("..", "..", "lab", "corpus")
	var subjects []string
	fail := ""
	runCheck = func(_ context.Context, o check.Options) (*report.Report, error) {
		subjects = append(subjects, o.Request.String())
		if fail != "" && strings.Contains(o.Request.Name, fail) {
			return nil, errors.New("engine down")
		}
		if o.Script == nil && strings.Contains(o.Request.Name, "m02") {
			t.Errorf("m02 ran without its script")
		}
		return &report.Report{Verdict: report.VerdictNoFindings}, nil
	}
	bw := fakeBulwark(t)
	out := filepath.Join(t.TempDir(), "bench")
	code, stdout, stderr := run("bench", "--corpus", corpus, "--set", "held-out", "--repeat", "1", "--out", out, "--bulwark", bw)
	if code != ExitOK || !strings.Contains(stdout, "held-out: detection 0/3") || len(subjects) != 5 {
		t.Fatalf("%d %q %q %v", code, stdout, stderr, subjects)
	}
	if _, err := os.Stat(filepath.Join(out, "bench.md")); err != nil {
		t.Fatal(err)
	}
	subjects, fail = nil, "m02"
	code, _, stderr = run("bench", "--corpus", corpus, "--set", "tuning", "--repeat", "1", "--out", filepath.Join(t.TempDir(), "b"), "--bulwark", bw)
	if code != ExitError || !strings.Contains(stderr, "m02-raw-ip-connect") || len(subjects) != 20 {
		t.Fatalf("failed fixture: %d %q %d", code, stderr, len(subjects))
	}
	for _, args := range [][]string{
		{"bench", "extra"},
		{"bench", "--repeat", "0"},
	} {
		if code, _, _ := run(args...); code != ExitUsage {
			t.Errorf("%v: %d, want usage", args, code)
		}
	}
	if code, _, _ := run("bench", "--corpus", t.TempDir(), "--bulwark", bw); code != ExitError {
		t.Errorf("empty corpus dir: %d", code)
	}
}
