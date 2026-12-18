// Package verdict applies the versioned rule table (DESIGN.md §5.10, FR-009,
// NFR-005). The table is data, embedded in each release; the report records
// its version and the rules that fired. Evaluation is deterministic: the
// same inputs give the same verdict and the same reasons in the same order.
package verdict

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/version"
)

//go:embed rules.v1.json
var rulesV1 []byte

// Table is a rule table.
type Table struct {
	Version int    `json:"version"`
	Rules   []Rule `json:"rules"`
}

// Rule fires when every condition in When holds.
type Rule struct {
	ID      string `json:"id"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
	When    When   `json:"when"`
}

// When holds a rule's conditions. Finding conditions (check, phase,
// severity) must all hold for one finding.
type When struct {
	Check               string   `json:"check,omitempty"`
	Phase               string   `json:"phase,omitempty"`
	Severity            []string `json:"severity,omitempty"`
	Provenance          []string `json:"provenance,omitempty"`
	Diff                bool     `json:"diff,omitempty"`
	RefusedDependencies bool     `json:"refused_dependencies,omitempty"`
	IsolationNot        string   `json:"isolation_not,omitempty"`
}

func (w When) findingRule() bool { return w.Check != "" || w.Phase != "" || len(w.Severity) > 0 }

func (w When) empty() bool {
	return !w.findingRule() && len(w.Provenance) == 0 && !w.Diff && !w.RefusedDependencies && w.IsolationNot == ""
}

// Input is what a verdict depends on.
type Input struct {
	Findings    []report.Finding
	Provenance  string // report.Provenance.Status
	Refused     int    // refused dependencies
	DiffChanges int    // changes from the baseline
	Isolation   string // hostinfo level
}

// Load parses and checks a table.
func Load(b []byte) (*Table, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var t Table
	if err := d.Decode(&t); err != nil {
		return nil, fmt.Errorf("rule table: %w", err)
	}
	if t.Version < 1 {
		return nil, errors.New("rule table: version missing")
	}
	for _, r := range t.Rules {
		switch r.Verdict {
		case report.VerdictBlock, report.VerdictReview:
		default:
			return nil, fmt.Errorf("rule %s: verdict %q", r.ID, r.Verdict)
		}
		if r.ID == "" || r.Reason == "" || r.When.empty() {
			return nil, fmt.Errorf("rule %q: id, reason, and a condition are required", r.ID)
		}
		for _, s := range r.When.Severity {
			if s != report.SeverityHigh && s != report.SeverityMedium && s != report.SeverityLow {
				return nil, fmt.Errorf("rule %s: severity %q", r.ID, s)
			}
		}
	}
	return &t, nil
}

// Default is the table shipped with this release.
func Default() *Table {
	t, err := Load(rulesV1)
	if err != nil {
		panic(err) // the embedded table is tested
	}
	if t.Version != version.RuleTable {
		panic(fmt.Sprintf("embedded rule table is version %d, version.RuleTable is %d", t.Version, version.RuleTable))
	}
	return t
}

// Evaluate returns the verdict and, in rule order, the reasons for it: the
// rules that fired for the winning verdict, then those for `review` when
// the verdict is `block`, so a reader sees everything that needs a look.
func (t *Table) Evaluate(in Input) (string, []string) {
	fired := map[string][]string{}
	for _, r := range t.Rules {
		if reason, ok := r.fires(in); ok {
			fired[r.Verdict] = append(fired[r.Verdict], reason)
		}
	}
	switch {
	case len(fired[report.VerdictBlock]) > 0:
		return report.VerdictBlock, append(fired[report.VerdictBlock], fired[report.VerdictReview]...)
	case len(fired[report.VerdictReview]) > 0:
		return report.VerdictReview, fired[report.VerdictReview]
	}
	return report.VerdictNoFindings, []string{}
}

func (r Rule) fires(in Input) (string, bool) {
	w := r.When
	var ids []string
	if w.findingRule() {
		for _, f := range in.Findings {
			if (w.Check == "" || f.Check == w.Check) && (w.Phase == "" || f.Phase == w.Phase) && (len(w.Severity) == 0 || slices.Contains(w.Severity, f.Severity)) {
				ids = append(ids, f.ID)
			}
		}
		if len(ids) == 0 {
			return "", false
		}
	}
	if len(w.Provenance) > 0 && !slices.Contains(w.Provenance, in.Provenance) {
		return "", false
	}
	if w.Diff && in.DiffChanges == 0 {
		return "", false
	}
	if w.RefusedDependencies && in.Refused == 0 {
		return "", false
	}
	if w.IsolationNot != "" && in.Isolation == w.IsolationNot {
		return "", false
	}
	reason := r.ID + ": " + r.Reason
	switch {
	case len(ids) > 0:
		slices.Sort(ids)
		if len(ids) > 10 {
			ids = append(ids[:10:10], fmt.Sprintf("and %d more", len(ids)-10))
		}
		reason += " (" + strings.Join(ids, ", ") + ")"
	case w.Diff:
		reason += fmt.Sprintf(" (%d changes)", in.DiffChanges)
	case w.RefusedDependencies:
		reason += fmt.Sprintf(" (%d)", in.Refused)
	}
	return reason, true
}
