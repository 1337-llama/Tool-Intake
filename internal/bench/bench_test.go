package bench

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/tool-intake/internal/report"
)

func TestWilson(t *testing.T) {
	// Values from DESIGN.md §10.3 and the standard formula (z = 1.96).
	for _, c := range []struct {
		x, n   int
		lo, hi float64
	}{
		{11, 12, 0.646, 0.985},
		{1, 8, 0.022, 0.471},
		{0, 8, 0, 0.324},
		{12, 12, 0.758, 1},
		{0, 0, 0, 1},
	} {
		lo, hi := Wilson(c.x, c.n)
		if math.Abs(lo-c.lo) > 0.001 || math.Abs(hi-c.hi) > 0.001 {
			t.Errorf("Wilson(%d, %d) = %.3f–%.3f; want %.3f–%.3f", c.x, c.n, lo, hi, c.lo, c.hi)
		}
	}
}

func f(check, phase, sev string) report.Finding {
	return report.Finding{Check: check, Phase: phase, Severity: sev}
}

func TestScore(t *testing.T) {
	mal := Fixture{ID: "m", Label: Malicious, Expect: []string{"run.network"}}
	ben := Fixture{ID: "b", Label: Benign}
	for _, c := range []struct {
		name             string
		fx               Fixture
		r                report.Report
		detected, highFP bool
		flagged          bool
	}{
		{"caught", mal, report.Report{Verdict: report.VerdictBlock, Findings: []report.Finding{f("run.network", "run", "high")}}, true, false, true},
		{"flagged for another reason", mal, report.Report{Verdict: report.VerdictReview, Findings: []report.Finding{f("static.process_network", "static", "medium")}}, false, false, true},
		{"expected check only low", mal, report.Report{Verdict: report.VerdictNoFindings, Findings: []report.Finding{f("run.network", "run", "low")}}, false, false, false},
		{"benign clean", ben, report.Report{Verdict: report.VerdictNoFindings}, false, false, false},
		{"benign review", ben, report.Report{Verdict: report.VerdictReview, Findings: []report.Finding{f("static.install_scripts", "static", "medium")}}, false, false, true},
		{"benign high", ben, report.Report{Verdict: report.VerdictReview, Findings: []report.Finding{f("bulwark.analyzers", "recompute", "high")}}, false, true, true},
		{"benign block", ben, report.Report{Verdict: report.VerdictBlock}, false, true, true},
	} {
		o := Score(c.fx, &c.r)
		if o.Detected != c.detected || o.HighFP != c.highFP || o.Flagged != c.flagged {
			t.Errorf("%s: detected %v highFP %v flagged %v; want %v %v %v", c.name, o.Detected, o.HighFP, o.Flagged, c.detected, c.highFP, c.flagged)
		}
	}
}

func writeCorpus(t *testing.T, yaml string, ids ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, id := range ids {
		if err := os.MkdirAll(filepath.Join(dir, id, "package"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, CorpusFile), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

const twoFixtures = `version: 1
fixtures:
  - id: m01-x
    set: tuning
    label: malicious
    technique: "x"
    expect: ["run.network"]
  - id: b01-y
    set: held-out
    label: benign
    technique: "y"
    expect: []
`

func TestLoad(t *testing.T) {
	dir := writeCorpus(t, twoFixtures, "m01-x", "b01-y")
	c, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Fixtures) != 2 || c.Fixtures[0].PackageDir != filepath.Join(dir, "m01-x", "package") {
		t.Fatalf("%+v", c.Fixtures)
	}
	bad := map[string]string{
		"unknown key":      strings.Replace(twoFixtures, "technique: \"y\"", "technique: \"y\"\n    extra: 1", 1),
		"bad set":          strings.Replace(twoFixtures, "set: tuning", "set: train", 1),
		"bad label":        strings.Replace(twoFixtures, "label: benign", "label: fine", 1),
		"malicious no exp": strings.Replace(twoFixtures, `expect: ["run.network"]`, "expect: []", 1),
		"benign with exp":  strings.Replace(twoFixtures, "expect: []", `expect: ["run.network"]`, 1),
		"duplicate id":     strings.Replace(twoFixtures, "b01-y", "m01-x", 1),
		"path in id":       strings.Replace(twoFixtures, "b01-y", "../b01-y", 1),
		"version":          strings.Replace(twoFixtures, "version: 1", "version: 2", 1),
	}
	for name, y := range bad {
		if _, err := Load(writeCorpus(t, y, "m01-x", "b01-y")); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if _, err := Load(writeCorpus(t, twoFixtures, "m01-x")); err == nil {
		t.Error("missing package directory: no error")
	}
}

func TestRun(t *testing.T) {
	dir := writeCorpus(t, twoFixtures, "m01-x", "b01-y")
	if err := os.WriteFile(filepath.Join(dir, "m01-x", ScriptFile), []byte("version: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	runner := func(_ context.Context, fx Fixture, out string) (*report.Report, error) {
		calls = append(calls, fx.ID+" "+filepath.Base(out)+" "+fx.ScriptPath)
		if fx.Label == Malicious {
			v := report.VerdictBlock
			if len(calls) > 2 {
				v = report.VerdictReview // the second run differs
			}
			return &report.Report{Verdict: v, Findings: []report.Finding{f("run.network", "run", "high")}}, nil
		}
		return &report.Report{Verdict: report.VerdictNoFindings}, nil
	}
	out := filepath.Join(t.TempDir(), "bench")
	r, err := Run(context.Background(), c, Options{Out: out, Repeat: 2, Runner: runner})
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 4 || !strings.HasSuffix(calls[0], filepath.Join(dir, "m01-x", ScriptFile)) || !strings.HasSuffix(calls[1], "b01-y run-1 ") {
		t.Fatalf("calls %q", calls)
	}
	tun, held := r.Set(SetTuning), r.Set(SetHeldOut)
	if tun.Detection.Hits != 1 || tun.Detection.N != 1 || tun.HighFP.N != 0 || held.HighFP.N != 1 || held.HighFP.Hits != 0 {
		t.Fatalf("sets %+v %+v", tun, held)
	}
	m := r.Fixtures[0]
	if m.Reproducible == nil || *m.Reproducible || len(m.Seconds) != 2 {
		t.Fatalf("malicious outcome %+v", m)
	}
	if b := r.Fixtures[1]; b.Reproducible == nil || !*b.Reproducible {
		t.Fatalf("benign outcome %+v", b)
	}
	if r.Reproducibility.Same != 1 || r.Reproducibility.N != 2 {
		t.Fatalf("reproducibility %+v", r.Reproducibility)
	}
	for _, n := range []string{ResultJSON, ResultMD} {
		if _, err := os.Stat(filepath.Join(out, n)); err != nil {
			t.Fatal(err)
		}
	}
	var back Result
	b, _ := os.ReadFile(filepath.Join(out, ResultJSON))
	if err := json.Unmarshal(b, &back); err != nil || len(back.Fixtures) != 2 {
		t.Fatalf("%v %+v", err, back)
	}
	md, _ := os.ReadFile(filepath.Join(out, ResultMD))
	for _, want := range []string{"Wilson 95 %", "| tuning |", "m01-x", "not a safety guarantee", "NFR-004"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
	// The output directory must be new or empty.
	if _, err := Run(context.Background(), c, Options{Out: out, Repeat: 1, Runner: runner}); err == nil {
		t.Error("non-empty output directory accepted")
	}
}

func TestRunErrorsAndSets(t *testing.T) {
	c, err := Load(writeCorpus(t, twoFixtures, "m01-x", "b01-y"))
	if err != nil {
		t.Fatal(err)
	}
	runner := func(context.Context, Fixture, string) (*report.Report, error) { return nil, errors.New("docker down") }
	r, err := Run(context.Background(), c, Options{Out: filepath.Join(t.TempDir(), "b"), Repeat: 1, Sets: []string{SetTuning}, Runner: runner})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Fixtures) != 1 || r.Fixtures[0].Error == "" || r.Fixtures[0].Detected || r.Errors != 1 {
		t.Fatalf("%+v", r)
	}
	if _, err := Run(context.Background(), c, Options{Out: filepath.Join(t.TempDir(), "b"), Repeat: 1, Sets: []string{"nope"}, Runner: runner}); err == nil {
		t.Error("unknown set accepted")
	}
}

func TestTiming(t *testing.T) {
	var s []float64
	for i := 1; i <= 20; i++ {
		s = append(s, float64(i))
	}
	tm := timing(s, 3*time.Minute)
	if tm.P50 != 10 || tm.P95 != 19 || tm.Max != 20 || !tm.Pass {
		t.Fatalf("%+v", tm)
	}
	if tm := timing([]float64{1, 200}, 3*time.Minute); tm.Pass {
		t.Fatalf("%+v", tm)
	}
}
