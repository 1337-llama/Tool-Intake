package sandbox

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/static"
)

// AnalyzeTimeout is the analyzer phase budget (§5.7).
const AnalyzeTimeout = 30 * time.Second

// Analyze runs intake-analyze in C1 over the artifact at hostPath (AC-6).
// It never fails open: every error becomes an analyzer.failed finding.
func Analyze(ctx context.Context, eng Engine, image, runID, hostPath, kind string, timeout time.Duration) *static.Output {
	out, err := analyze(ctx, eng, image, runID, hostPath, kind, timeout)
	if err != nil {
		return &static.Output{
			Schema:   static.OutputSchema,
			Kind:     kind,
			Manifest: static.Manifest{Dependencies: []string{}},
			Findings: []report.Finding{static.Failed(err)},
			Skipped:  []report.Skipped{},
		}
	}
	return out
}

func analyze(ctx context.Context, eng Engine, image, runID, hostPath, kind string, timeout time.Duration) (*static.Output, error) {
	abs, err := filepath.Abs(hostPath)
	if err != nil {
		return nil, err
	}
	cfg := Hardened(RoleAnalyzer, runID, image, []string{"/usr/local/bin/intake-analyze", "--kind", kind, "/in/artifact"}, "none")
	cfg.HostConfig.Binds = []string{abs + ":/in/artifact:ro"}
	r, err := Run(ctx, eng, cfg, timeout, static.MaxOutputBytes, false)
	switch {
	case err != nil:
		return nil, fmt.Errorf("analyzer container: %w", err)
	case r.TimedOut:
		return nil, fmt.Errorf("analyzer timed out after %s", timeout)
	case r.OOMKilled:
		return nil, errors.New("analyzer ran out of memory")
	case r.Output.Truncated:
		return nil, fmt.Errorf("analyzer output larger than %d bytes", static.MaxOutputBytes)
	case r.ExitCode != 0:
		return nil, fmt.Errorf("analyzer exited with status %d: %.200q", r.ExitCode, r.Output.Stderr)
	}
	o, err := static.ParseOutput(r.Output.Stdout)
	if err != nil {
		return nil, err
	}
	if o.Kind != kind {
		return nil, fmt.Errorf("analyzer reported kind %q, want %q", o.Kind, kind)
	}
	return o, nil
}
