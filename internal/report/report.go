// Package report is the intake report, schema v1 (DESIGN.md §6.2, decision 20).
package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// SchemaVersion is the report schema this package reads and writes.
const SchemaVersion = 1

// Verdicts (DESIGN.md §1.3, §5.10). There is deliberately no "safe".
const (
	VerdictBlock      = "block"
	VerdictReview     = "review"
	VerdictNoFindings = "no-findings"
)

// Severities of a finding.
const (
	SeverityLow    = "low"
	SeverityMedium = "medium"
	SeverityHigh   = "high"
)

// Report is one intake run's result.
type Report struct {
	SchemaVersion    int               `json:"schema_version"`
	RunID            string            `json:"run_id"`
	IntakeVersion    string            `json:"intake_version"`
	RuleTableVersion int               `json:"rule_table_version"`
	BulwarkVersion   string            `json:"bulwark_version"`
	Images           map[string]string `json:"images"`
	Host             Host              `json:"host"`
	Subject          Subject           `json:"subject"`
	Provenance       Provenance        `json:"provenance"`
	Dependencies     Dependencies      `json:"dependencies"`
	ChecksRun        []string          `json:"checks_run"`
	ChecksSkipped    []Skipped         `json:"checks_skipped"`
	Findings         []Finding         `json:"findings"`
	Observed         Observed          `json:"observed"`
	Diff             Diff              `json:"diff"`
	Verdict          string            `json:"verdict"`
	VerdictReasons   []string          `json:"verdict_reasons,omitempty"`
	Limits           []string          `json:"limits"`
}

// Host is where the run happened (FR-020).
type Host struct {
	OS        string `json:"os"`
	Runtime   string `json:"runtime"`
	Isolation string `json:"isolation"`
}

// Subject is the package version that was vetted.
type Subject struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	File      string `json:"file,omitempty"`
	Integrity string `json:"integrity"`
}

// Provenance is the result of the provenance checks (DESIGN.md §5.3).
type Provenance struct {
	Status     string `json:"status"` // verified | none | failed | not-applicable | not-checked
	SignedBy   string `json:"signed_by,omitempty"`
	ClaimsRepo string `json:"claims_repo,omitempty"`
	Match      *bool  `json:"match,omitempty"`
}

// Dependencies summarizes the prefetched dependency set (DESIGN.md §5.4).
type Dependencies struct {
	Count    int      `json:"count"`
	Lockfile string   `json:"lockfile,omitempty"`
	Refused  []string `json:"refused"`
}

// Skipped is a check that did not run, with the reason.
type Skipped struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// Finding is one result from one check.
type Finding struct {
	ID       string `json:"id"`
	Check    string `json:"check"`
	Phase    string `json:"phase,omitempty"` // static | install | run | recompute
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
	Evidence string `json:"evidence,omitempty"`
}

// Observed counts what the sandbox saw.
type Observed struct {
	Tools             int `json:"tools"`
	Prompts           int `json:"prompts"`
	ResourceTemplates int `json:"resource_templates"`
	ProcessSamplingMS int `json:"process_sampling_ms"`
}

// Diff is the comparison with the baseline (DESIGN.md §5.11).
type Diff struct {
	Baseline *string  `json:"baseline"`
	Changes  []Change `json:"changes,omitempty"`
}

// Change is one difference from the baseline.
type Change struct {
	Kind   string `json:"kind"` // added | removed | changed
	Item   string `json:"item"` // e.g. "tool send_email", "dependency left-pad"
	Detail string `json:"detail,omitempty"`
}

// StandardLimits are stated in every report, whatever the JSON says (NFR-006).
var StandardLimits = []string{
	"Sandbox-aware or time-delayed behavior may not appear in this run.",
	"Processes shorter than the sampling interval may be missed.",
	"IPv6 is disabled in the sandbox, so IPv6-only behavior is not observed.",
	"A report with no findings means no findings with these checks; it is not a safety guarantee.",
}

// Validate checks the fields every consumer relies on (spec 001 AC-4).
func (r *Report) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if r.SchemaVersion != SchemaVersion {
		bad("schema_version %d is not %d", r.SchemaVersion, SchemaVersion)
	}
	if r.RunID == "" {
		bad("run_id is missing")
	}
	switch r.Verdict {
	case VerdictBlock, VerdictReview, VerdictNoFindings:
	default:
		bad("verdict %q is not block, review, or no-findings", r.Verdict)
	}
	switch r.Host.Isolation {
	case "guaranteed", "not-guaranteed":
	default:
		bad("host.isolation %q is not guaranteed or not-guaranteed", r.Host.Isolation)
	}
	if r.Subject.Ecosystem == "" || r.Subject.Name == "" {
		bad("subject.ecosystem and subject.name are required")
	}
	if r.ChecksRun == nil {
		bad("checks_run is missing")
	}
	if r.ChecksSkipped == nil {
		bad("checks_skipped is missing")
	}
	if r.Limits == nil {
		bad("limits is missing")
	}
	for i, f := range r.Findings {
		switch f.Severity {
		case SeverityLow, SeverityMedium, SeverityHigh:
		default:
			bad("findings[%d].severity %q is not low, medium, or high", i, f.Severity)
		}
		if f.Check == "" {
			bad("findings[%d].check is missing", i)
		}
	}
	return errors.Join(errs...)
}

// MaxReportBytes caps how much Read accepts (NFR-007).
const MaxReportBytes = 16 << 20

// Read decodes and validates a report.
func Read(rd io.Reader) (*Report, error) {
	b, err := io.ReadAll(io.LimitReader(rd, MaxReportBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxReportBytes {
		return nil, fmt.Errorf("report is larger than %d bytes", MaxReportBytes)
	}
	var r Report
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("report: %w", err)
	}
	if err := r.Validate(); err != nil {
		return nil, fmt.Errorf("report: %w", err)
	}
	return &r, nil
}
