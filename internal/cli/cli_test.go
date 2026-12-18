package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(args, strings.NewReader(""), &out, &errb)
	return code, out.String(), errb.String()
}

// Verifies: spec 001 AC-1
func TestUsage(t *testing.T) {
	if code, _, errs := run(); code != ExitUsage || !strings.Contains(errs, "usage:") {
		t.Errorf("no args: %d %q", code, errs)
	}
	if code, _, _ := run("frobnicate"); code != ExitUsage {
		t.Errorf("unknown: %d", code)
	}
	defer func(p []string) { planned = p }(planned)
	planned = []string{"later"}
	if code, _, errs := run("later"); code != ExitError || !strings.Contains(errs, "not implemented") {
		t.Errorf("planned: %d %q", code, errs)
	}
}

// Verifies: spec 001 AC-2
func TestVersion(t *testing.T) {
	code, out, _ := run("version")
	if code != ExitOK || !strings.Contains(out, "bulwark 0.2.0") || !strings.Contains(out, "rule-table 1") || !strings.Contains(out, "tools-image intake-tools:dev") || !strings.Contains(out, "bulwark-sha256 a124e39f") {
		t.Errorf("%d %q", code, out)
	}
}

// Verifies: spec 001 AC-10
func TestRender(t *testing.T) {
	code, out, errs := run("render", "../report/testdata/block.json")
	if code != ExitOK || !strings.HasPrefix(out, "> **Isolation is not guaranteed") {
		t.Errorf("valid: %d %q %q", code, out[:min(80, len(out))], errs)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{"schema_version":1,"verdict":"safe"}`), 0o644)
	if code, _, errs := run("render", bad); code != ExitError || !strings.Contains(errs, "verdict") {
		t.Errorf("invalid: %d %q", code, errs)
	}
}

// Verifies: spec 004 AC-7
func TestGCUsageAndEngineError(t *testing.T) {
	if code, _, _ := run("gc", "extra"); code != ExitUsage {
		t.Errorf("gc extra: %d", code)
	}
	t.Setenv("DOCKER_HOST", "tcp://192.0.2.10:2375")
	if code, _, errs := run("gc"); code != ExitError || !strings.Contains(errs, "unix://") {
		t.Errorf("remote engine: %d %q", code, errs)
	}
}
