package report

import (
	"os"
	"strings"
	"testing"
)

func validReport() *Report {
	return &Report{
		SchemaVersion: 1, RunID: "run_2026-12-18T02-00-00Z_7c1e", IntakeVersion: "0.1.0",
		RuleTableVersion: 1, BulwarkVersion: "0.2.0",
		Host:          Host{OS: "linux", Runtime: "docker-engine 29.9.3", Isolation: "guaranteed"},
		Subject:       Subject{Ecosystem: "npm", Name: "@example/mcp-notes", Version: "1.4.2", Integrity: "sha512-AAAA"},
		Provenance:    Provenance{Status: "none"},
		Dependencies:  Dependencies{Refused: []string{}},
		ChecksRun:     []string{"static.install_scripts"},
		ChecksSkipped: []Skipped{},
		Findings:      []Finding{},
		Verdict:       VerdictReview,
		Limits:        []string{},
	}
}

// Verifies: NFR-006 (spec 001 AC-4)
func TestValidate(t *testing.T) {
	if err := validReport().Validate(); err != nil {
		t.Fatalf("valid report rejected: %v", err)
	}
	cases := map[string]func(*Report){
		"checks_run":     func(r *Report) { r.ChecksRun = nil },
		"checks_skipped": func(r *Report) { r.ChecksSkipped = nil },
		"limits":         func(r *Report) { r.Limits = nil },
		"verdict":        func(r *Report) { r.Verdict = "safe" },
		"isolation":      func(r *Report) { r.Host.Isolation = "" },
		"schema_version": func(r *Report) { r.SchemaVersion = 2 },
		"severity":       func(r *Report) { r.Findings = []Finding{{Check: "x", Severity: "critical"}} },
	}
	for want, mutate := range cases {
		r := validReport()
		mutate(r)
		err := r.Validate()
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
}

// Verifies: NFR-006, NFR-007 (spec 001 AC-4): unknown fields and missing arrays are refused when reading.
func TestRead(t *testing.T) {
	if _, err := Read(strings.NewReader(`{"schema_version":1,"surprise":true}`)); err == nil {
		t.Error("unknown field accepted")
	}
	f, err := os.Open("testdata/block.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := Read(f); err != nil {
		t.Errorf("testdata/block.json: %v", err)
	}
}
