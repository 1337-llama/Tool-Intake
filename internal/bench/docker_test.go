package bench_test

// Docker test for `intake bench` (spec 011): real intake runs over a
// subset of the shipped corpus. The full corpus runs with `make bench`.
// Needs INTAKE_DOCKER_TESTS=1, the intake-tools image, and INTAKE_BULWARK.

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/1337-llama/tool-intake/internal/bench"
	"github.com/1337-llama/tool-intake/internal/check"
	"github.com/1337-llama/tool-intake/internal/engine"
	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/script"
	"github.com/1337-llama/tool-intake/internal/subject"
)

// Verifies: spec 011 AC-3 to AC-6 with one caught, one missed, and one
// benign fixture, each run twice
func TestDockerBenchSubset(t *testing.T) {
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
	c, err := bench.Load("../../lab/corpus")
	if err != nil {
		t.Fatal(err)
	}
	keep := map[string]bool{"m02-raw-ip-connect": true, "m07-typosquat": true, "b02-spawns-processes": true}
	var sub []bench.Fixture
	for _, fx := range c.Fixtures {
		if keep[fx.ID] {
			sub = append(sub, fx)
		}
	}
	c.Fixtures = sub
	sock, _ := engine.SocketFromEnv()
	eng := engine.New(sock)
	runner := func(ctx context.Context, fx bench.Fixture, out string) (*report.Report, error) {
		req, err := subject.Parse("dir:" + fx.PackageDir)
		if err != nil {
			return nil, err
		}
		var s *script.Script
		if fx.ScriptPath != "" {
			if s, err = script.Load(fx.ScriptPath); err != nil {
				return nil, err
			}
		}
		return check.Run(ctx, check.Options{Request: req, Out: out, Script: s, ToolsImage: img, Bulwark: bw,
			ExtraCA: os.Getenv("INTAKE_EXTRA_CA"), Engine: eng})
	}
	out := filepath.Join(t.TempDir(), "bench")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	r, err := bench.Run(ctx, c, bench.Options{Out: out, Repeat: 2, Runner: runner})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bench.Outcome{}
	for _, o := range r.Fixtures {
		got[o.ID] = o
		if o.Error != "" {
			t.Errorf("%s: %s", o.ID, o.Error)
		}
	}
	if o := got["m02-raw-ip-connect"]; !o.Detected || o.Verdict != report.VerdictBlock {
		t.Errorf("raw-IP fixture not caught: %+v", o)
	}
	if o := got["m07-typosquat"]; o.Detected {
		t.Errorf("typosquat caught without a reference list: %+v", o)
	}
	if o := got["b02-spawns-processes"]; o.HighFP {
		t.Errorf("benign process fixture is a high-severity false positive: %+v", o)
	}
	if r.Reproducibility.N != 3 || r.Reproducibility.Same != 3 {
		t.Errorf("reproducibility %+v", r.Reproducibility)
	}
	if !r.Timing.Pass || r.Timing.Runs != 6 {
		t.Errorf("timing %+v", r.Timing)
	}
	for _, n := range []string{bench.ResultJSON, bench.ResultMD, "m02-raw-ip-connect/run-2/report.json"} {
		if _, err := os.Stat(filepath.Join(out, n)); err != nil {
			t.Error(err)
		}
	}
}
