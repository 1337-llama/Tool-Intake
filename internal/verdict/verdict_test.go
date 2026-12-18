package verdict

import (
	"strings"
	"testing"

	"github.com/1337-llama/tool-intake/internal/report"
)

func f(id, check, phase, sev string) report.Finding {
	return report.Finding{ID: id, Check: check, Phase: phase, Severity: sev}
}

func TestTableLoads(t *testing.T) {
	tb := Default()
	if tb.Version != 1 || len(tb.Rules) != 11 {
		t.Fatalf("table %d rules %d", tb.Version, len(tb.Rules))
	}
}

func TestEvaluate(t *testing.T) {
	clean := Input{Provenance: "verified", Isolation: "guaranteed"}
	cases := []struct {
		name    string
		in      Input
		verdict string
		reason  string
	}{
		{"nothing", clean, report.VerdictNoFindings, ""},
		{"low only", Input{Provenance: "verified", Isolation: "guaranteed", Findings: []report.Finding{f("F-1", "run.process", "run", "low")}}, report.VerdictNoFindings, ""},
		{"install high", Input{Provenance: "verified", Isolation: "guaranteed", Findings: []report.Finding{f("F-1", "install.fs_write", "install", "high")}}, report.VerdictBlock, "B1"},
		{"install network", Input{Provenance: "verified", Isolation: "guaranteed", Findings: []report.Finding{f("F-2", "install.network", "install", "low")}}, report.VerdictBlock, "B2: network attempt during install (F-2)"},
		{"provenance failed", Input{Provenance: "failed", Isolation: "guaranteed"}, report.VerdictBlock, "B3"},
		{"mismatch", Input{Provenance: "verified", Isolation: "guaranteed", Findings: []report.Finding{f("F-1", "integrity.observation_mismatch", "recompute", "high")}}, report.VerdictBlock, "B4"},
		{"run unexpected", Input{Provenance: "verified", Isolation: "guaranteed", Findings: []report.Finding{f("F-1", "run.network", "run", "high")}}, report.VerdictBlock, "B5"},
		{"run expected", Input{Provenance: "verified", Isolation: "guaranteed", Findings: []report.Finding{f("F-1", "run.network", "run", "low")}}, report.VerdictNoFindings, ""},
		{"static medium", Input{Provenance: "verified", Isolation: "guaranteed", Findings: []report.Finding{f("F-1", "static.dynamic_eval", "static", "medium")}}, report.VerdictReview, "R1"},
		{"static high is review", Input{Provenance: "verified", Isolation: "guaranteed", Findings: []report.Finding{f("F-1", "static.dynamic_eval", "static", "high")}}, report.VerdictReview, "R1"},
		{"no provenance", Input{Provenance: "none", Isolation: "guaranteed"}, report.VerdictReview, "R2"},
		{"diff", Input{Provenance: "verified", Isolation: "guaranteed", DiffChanges: 2}, report.VerdictReview, "R3: differs from the catalog baseline (2 changes)"},
		{"analyzer failed", Input{Provenance: "verified", Isolation: "guaranteed", Findings: []report.Finding{f("F-1", "analyzer.failed", "static", "high")}}, report.VerdictReview, "R4"},
		{"refused", Input{Provenance: "verified", Isolation: "guaranteed", Refused: 1}, report.VerdictReview, "R5"},
		{"isolation", Input{Provenance: "verified", Isolation: "not-guaranteed"}, report.VerdictReview, "R6"},
	}
	for _, c := range cases {
		v, reasons := Default().Evaluate(c.in)
		if v != c.verdict {
			t.Errorf("%s: verdict %s, want %s (%v)", c.name, v, c.verdict, reasons)
		}
		if !strings.Contains(strings.Join(reasons, "\n"), c.reason) {
			t.Errorf("%s: reasons %q lack %q", c.name, reasons, c.reason)
		}
	}
}

func TestEvaluateDeterministic(t *testing.T) {
	in := Input{Provenance: "none", Isolation: "not-guaranteed", Refused: 1, Findings: []report.Finding{
		f("F-2", "run.network", "run", "high"), f("F-1", "install.network", "install", "high"), f("F-3", "static.x", "static", "medium")}}
	v1, r1 := Default().Evaluate(in)
	in.Findings[0], in.Findings[1] = in.Findings[1], in.Findings[0]
	v2, r2 := Default().Evaluate(in)
	if v1 != report.VerdictBlock || v1 != v2 || strings.Join(r1, "|") != strings.Join(r2, "|") {
		t.Fatalf("not deterministic: %s %v / %s %v", v1, r1, v2, r2)
	}
	if !strings.HasPrefix(r1[0], "B1") {
		t.Fatalf("block reasons first in rule order: %v", r1)
	}
}

func TestLoadRefusesBadTables(t *testing.T) {
	for name, b := range map[string]string{
		"unknown verdict": `{"version":1,"rules":[{"id":"X","verdict":"safe","reason":"r","when":{"check":"a"}}]}`,
		"empty when":      `{"version":1,"rules":[{"id":"X","verdict":"block","reason":"r","when":{}}]}`,
		"unknown key":     `{"version":1,"rules":[{"id":"X","verdict":"block","reason":"r","when":{"chek":"a"}}]}`,
		"bad severity":    `{"version":1,"rules":[{"id":"X","verdict":"block","reason":"r","when":{"severity":["huge"]}}]}`,
		"no version":      `{"rules":[]}`,
	} {
		if _, err := Load([]byte(b)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
