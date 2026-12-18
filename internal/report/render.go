package report

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/1337-llama/tool-intake/internal/termsafe"
)

// md escapes one untrusted string for Markdown (NFR-008).
func md(s string) string { return termsafe.Markdown(s) }

// VerdictText is the human wording of a verdict. Never "safe" (spec 001 AC-11).
func VerdictText(v string) string {
	switch v {
	case VerdictBlock:
		return "BLOCK: do not approve"
	case VerdictReview:
		return "REVIEW: a person must decide"
	case VerdictNoFindings:
		return "No findings with these checks"
	}
	return "INVALID VERDICT"
}

var severityRank = map[string]int{SeverityHigh: 0, SeverityMedium: 1, SeverityLow: 2}

// RenderMarkdown writes report.md for r (spec 001 AC-5, AC-6, AC-7, AC-11).
func RenderMarkdown(w io.Writer, r *Report) error {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }

	if r.Host.Isolation != "guaranteed" {
		p("> **Isolation is not guaranteed on this host** (%s, %s). Treat every result below as advisory.\n\n", md(r.Host.OS), md(r.Host.Runtime))
	}
	s := r.Subject
	if s.Version == "" {
		p("# Intake report: %s %s\n\n", md(s.Ecosystem), md(s.Name))
	} else {
		p("# Intake report: %s %s@%s\n\n", md(s.Ecosystem), md(s.Name), md(s.Version))
	}
	p("**Verdict: %s**\n\n", VerdictText(r.Verdict))
	for _, reason := range r.VerdictReasons {
		p("- %s\n", md(reason))
	}
	if len(r.VerdictReasons) > 0 {
		p("\n")
	}

	high, medium, low := 0, 0, 0
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityHigh:
			high++
		case SeverityMedium:
			medium++
		default:
			low++
		}
	}
	p("Findings: %d high, %d medium, %d low.\n\n", high, medium, low)

	p("## Subject\n\n| Field | Value |\n|---|---|\n")
	p("| Ecosystem | %s |\n| Name | %s |\n| Version | %s |\n", md(s.Ecosystem), md(s.Name), md(s.Version))
	if s.File != "" {
		p("| File | %s |\n", md(s.File))
	}
	p("| Integrity | %s |\n\n", md(s.Integrity))

	p("## Provenance\n\n| Field | Value |\n|---|---|\n| Status | %s |\n", md(r.Provenance.Status))
	if r.Provenance.SignedBy != "" {
		p("| Signed by | %s |\n", md(r.Provenance.SignedBy))
	}
	if r.Provenance.ClaimsRepo != "" {
		p("| Package claims to be from | %s |\n", md(r.Provenance.ClaimsRepo))
	}
	if r.Provenance.Match != nil {
		p("| Signer matches claim | %t |\n", *r.Provenance.Match)
	}
	p("\n")

	p("## Findings\n\n")
	if len(r.Findings) == 0 {
		p("None with the checks listed below.\n\n")
	} else {
		fs := slices.Clone(r.Findings)
		slices.SortStableFunc(fs, func(a, b Finding) int { return severityRank[a.Severity] - severityRank[b.Severity] })
		p("| ID | Severity | Phase | Check | Detail | Evidence |\n|---|---|---|---|---|---|\n")
		for _, f := range fs {
			p("| %s | %s | %s | %s | %s | %s |\n", md(f.ID), md(f.Severity), md(f.Phase), md(f.Check), md(f.Detail), md(f.Evidence))
		}
		p("\n")
	}

	p("## Changes since the last approved version\n\n")
	if r.Diff.Baseline == nil {
		p("No baseline: this package has no approved version in the catalog.\n\n")
	} else {
		p("Baseline: %s\n\n", md(*r.Diff.Baseline))
		if len(r.Diff.Changes) == 0 {
			p("No changes detected.\n\n")
		} else {
			p("| Change | Item | Detail |\n|---|---|---|\n")
			for _, c := range r.Diff.Changes {
				p("| %s | %s | %s |\n", md(c.Kind), md(c.Item), md(c.Detail))
			}
			p("\n")
		}
	}

	p("## Observed in the sandbox\n\n%d tools, %d prompts, %d resource templates. Processes sampled every %d ms.\n\n",
		r.Observed.Tools, r.Observed.Prompts, r.Observed.ResourceTemplates, r.Observed.ProcessSamplingMS)

	p("## Dependencies\n\n%d resolved", r.Dependencies.Count)
	if r.Dependencies.Lockfile != "" {
		p(" (lockfile: %s)", md(r.Dependencies.Lockfile))
	}
	p(".")
	if len(r.Dependencies.Refused) > 0 {
		p(" Refused:")
		for _, d := range r.Dependencies.Refused {
			p(" %s;", md(d))
		}
	}
	p("\n\n")

	p("## Checks that ran\n\n")
	for _, c := range r.ChecksRun {
		p("- %s\n", md(c))
	}
	p("\n## Checks that were skipped\n\n")
	if len(r.ChecksSkipped) == 0 {
		p("None.\n")
	}
	for _, c := range r.ChecksSkipped {
		p("- %s: %s\n", md(c.ID), md(c.Reason))
	}

	p("\n## What these checks cannot see\n\n")
	for _, l := range mergeLimits(r.Limits) {
		p("- %s\n", md(l))
	}

	p("\n## Versions\n\n| Item | Value |\n|---|---|\n| Run | %s |\n| Intake | %s |\n| Bulwark | %s |\n| Rule table | %d |\n",
		md(r.RunID), md(r.IntakeVersion), md(r.BulwarkVersion), r.RuleTableVersion)
	keys := make([]string, 0, len(r.Images))
	for k := range r.Images {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		p("| Image %s | %s |\n", md(k), md(r.Images[k]))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// mergeLimits returns the standard limits followed by any others in the report.
func mergeLimits(extra []string) []string {
	out := slices.Clone(StandardLimits)
	for _, l := range extra {
		if !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out
}
