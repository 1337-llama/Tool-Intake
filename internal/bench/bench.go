// Package bench runs `intake check` over the labeled lab corpus and reports
// detection and false-positive rates with Wilson intervals, run times, and
// rerun stability (DESIGN.md §10.3, FR-012, NFR-004, NFR-005; spec 011).
package bench

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/termsafe"
	"github.com/1337-llama/tool-intake/internal/version"
)

// Corpus layout: <dir>/corpus.yaml lists fixtures; each fixture is
// <dir>/<id>/package (the npm package, checked as a dir: subject) and an
// optional <dir>/<id>/script.yaml kept outside the package so it isn't
// analyzed as part of it.
const (
	CorpusFile = "corpus.yaml"
	ScriptFile = "script.yaml"
	ResultJSON = "bench.json"
	ResultMD   = "bench.md"
)

// Sets and labels.
const (
	SetTuning  = "tuning"
	SetHeldOut = "held-out"
	Malicious  = "malicious"
	Benign     = "benign"
)

// RunTimeLimit is NFR-004's bound on one intake run.
const RunTimeLimit = 3 * time.Minute

// Fixture is one labeled package.
type Fixture struct {
	ID        string   `yaml:"id" json:"id"`
	Set       string   `yaml:"set" json:"set"`
	Label     string   `yaml:"label" json:"label"`
	Technique string   `yaml:"technique" json:"technique"`
	Expect    []string `yaml:"expect" json:"expect"`
	Notes     string   `yaml:"notes" json:"notes,omitempty"`

	PackageDir string `yaml:"-" json:"-"`
	ScriptPath string `yaml:"-" json:"-"` // empty when the fixture has no script
}

// Corpus is corpus.yaml.
type Corpus struct {
	Version  int       `yaml:"version"`
	Fixtures []Fixture `yaml:"fixtures"`
}

var idRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Load reads and validates a corpus directory.
func Load(dir string) (*Corpus, error) {
	b, err := os.ReadFile(filepath.Join(dir, CorpusFile))
	if err != nil {
		return nil, err
	}
	var c Corpus
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", CorpusFile, err)
	}
	if c.Version != 1 {
		return nil, fmt.Errorf("%s: version %d; want 1", CorpusFile, c.Version)
	}
	seen := map[string]bool{}
	for i := range c.Fixtures {
		fx := &c.Fixtures[i]
		switch {
		case !idRe.MatchString(fx.ID):
			return nil, fmt.Errorf("fixture %q: id must be lower-case letters, digits, and dashes", fx.ID)
		case seen[fx.ID]:
			return nil, fmt.Errorf("fixture %q listed twice", fx.ID)
		case fx.Set != SetTuning && fx.Set != SetHeldOut:
			return nil, fmt.Errorf("fixture %s: set %q is not %s or %s", fx.ID, fx.Set, SetTuning, SetHeldOut)
		case fx.Label != Malicious && fx.Label != Benign:
			return nil, fmt.Errorf("fixture %s: label %q is not %s or %s", fx.ID, fx.Label, Malicious, Benign)
		case fx.Label == Malicious && len(fx.Expect) == 0:
			return nil, fmt.Errorf("fixture %s: a malicious fixture must name the checks that catch it", fx.ID)
		case fx.Label == Benign && len(fx.Expect) > 0:
			return nil, fmt.Errorf("fixture %s: a benign fixture expects no checks", fx.ID)
		}
		seen[fx.ID] = true
		fx.PackageDir = filepath.Join(dir, fx.ID, "package")
		if fi, err := os.Lstat(fx.PackageDir); err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("fixture %s: no package directory", fx.ID)
		}
		if fi, err := os.Lstat(filepath.Join(dir, fx.ID, ScriptFile)); err == nil && fi.Mode().IsRegular() {
			fx.ScriptPath = filepath.Join(dir, fx.ID, ScriptFile)
		}
	}
	return &c, nil
}

// Runner performs one intake of a fixture into the run directory out.
type Runner func(ctx context.Context, fx Fixture, out string) (*report.Report, error)

// Options configure a benchmark.
type Options struct {
	Out    string   // result directory; must be new or empty
	Sets   []string // empty means every set
	Repeat int      // runs per fixture; NFR-005 needs 2
	Runner Runner
	Log    io.Writer
}

// Rate is a proportion with its Wilson 95 % interval.
type Rate struct {
	Hits int     `json:"hits"`
	N    int     `json:"n"`
	Rate float64 `json:"rate"`
	Low  float64 `json:"low"`
	High float64 `json:"high"`
}

func rate(hits, n int) Rate {
	r := Rate{Hits: hits, N: n}
	if n > 0 {
		r.Rate = float64(hits) / float64(n)
	}
	r.Low, r.High = Wilson(hits, n)
	return r
}

// SetSummary scores one set (first runs only).
type SetSummary struct {
	Set string `json:"set"`
	// Detection: malicious fixtures flagged (block or review) by one of
	// their expected checks at medium or high severity.
	Detection Rate `json:"detection"`
	// Blocked: malicious fixtures with verdict block.
	Blocked Rate `json:"blocked"`
	// HighFP: benign fixtures with verdict block or any high finding.
	HighFP Rate `json:"high_severity_false_positives"`
	// BenignReview: benign fixtures sent to review for medium findings.
	BenignReview Rate `json:"benign_review"`
}

// Outcome is one fixture's result.
type Outcome struct {
	Fixture
	Verdict      string    `json:"verdict"`
	Checks       []string  `json:"checks"` // medium and high findings, check:severity
	Detected     bool      `json:"detected"`
	HighFP       bool      `json:"high_severity_false_positive"`
	Flagged      bool      `json:"flagged"`
	Seconds      []float64 `json:"seconds"`
	Reproducible *bool     `json:"reproducible,omitempty"` // nil with one run
	Error        string    `json:"error,omitempty"`
}

// Timing summarizes run times against NFR-004.
type Timing struct {
	Runs  int     `json:"runs"`
	P50   float64 `json:"p50_seconds"`
	P95   float64 `json:"p95_seconds"`
	Max   float64 `json:"max_seconds"`
	Limit float64 `json:"limit_seconds"`
	Pass  bool    `json:"pass"`
}

// Count is a plain tally.
type Count struct {
	Same int `json:"same"`
	N    int `json:"n"`
}

// Result is bench.json.
type Result struct {
	IntakeVersion    string       `json:"intake_version"`
	BulwarkVersion   string       `json:"bulwark_version"`
	RuleTableVersion int          `json:"rule_table_version"`
	Started          time.Time    `json:"started"`
	Repeat           int          `json:"repeat"`
	Sets             []SetSummary `json:"sets"`
	Timing           Timing       `json:"timing"`
	Reproducibility  Count        `json:"reproducibility"`
	Errors           int          `json:"errors"`
	Fixtures         []Outcome    `json:"fixtures"`
}

// Set returns one set's summary (zero if absent).
func (r *Result) Set(name string) SetSummary {
	for _, s := range r.Sets {
		if s.Set == name {
			return s
		}
	}
	return SetSummary{Set: name}
}

// Wilson is the Wilson score interval at 95 % (z = 1.96). With n = 0 it is
// the whole range.
func Wilson(x, n int) (float64, float64) {
	if n == 0 {
		return 0, 1
	}
	const z = 1.96
	p, nf := float64(x)/float64(n), float64(n)
	d := 1 + z*z/nf
	c := (p + z*z/(2*nf)) / d
	h := z / d * math.Sqrt(p*(1-p)/nf+z*z/(4*nf*nf))
	return math.Max(0, c-h), math.Min(1, c+h)
}

func medHigh(s string) bool { return s == report.SeverityMedium || s == report.SeverityHigh }

// Score scores one report against its fixture's label.
func Score(fx Fixture, r *report.Report) Outcome {
	o := Outcome{Fixture: fx, Verdict: r.Verdict, Checks: []string{}}
	o.Flagged = r.Verdict == report.VerdictBlock || r.Verdict == report.VerdictReview
	seen := map[string]bool{}
	for _, f := range r.Findings {
		if !medHigh(f.Severity) {
			continue
		}
		if k := f.Check + ":" + f.Severity; !seen[k] {
			seen[k] = true
			o.Checks = append(o.Checks, k)
		}
		if fx.Label == Malicious && o.Flagged && slices.Contains(fx.Expect, f.Check) {
			o.Detected = true
		}
		if fx.Label == Benign && f.Severity == report.SeverityHigh {
			o.HighFP = true
		}
	}
	if fx.Label == Benign && r.Verdict == report.VerdictBlock {
		o.HighFP = true
	}
	sort.Strings(o.Checks)
	return o
}

// stable is what NFR-005 compares between runs: the static findings and
// the verdict.
func stable(r *report.Report) string {
	var parts []string
	for _, f := range r.Findings {
		if f.Phase == "static" {
			parts = append(parts, strings.Join([]string{f.Check, f.Severity, f.Evidence, f.Detail}, "\x1f"))
		}
	}
	sort.Strings(parts)
	return r.Verdict + "\x1e" + strings.Join(parts, "\x1e")
}

// Run benchmarks the corpus. Runs go set by set in corpus order, all
// fixtures once and then again, so a rerun never directly follows its
// first run. A fixture whose run fails counts as missed (malicious) or
// not flagged (benign) and is listed with its error.
func Run(ctx context.Context, c *Corpus, opts Options) (*Result, error) {
	if opts.Repeat < 1 {
		opts.Repeat = 1
	}
	for _, s := range opts.Sets {
		if s != SetTuning && s != SetHeldOut {
			return nil, fmt.Errorf("unknown set %q", s)
		}
	}
	if err := prepareOut(opts.Out); err != nil {
		return nil, err
	}
	var fxs []Fixture
	for _, fx := range c.Fixtures {
		if len(opts.Sets) == 0 || slices.Contains(opts.Sets, fx.Set) {
			fxs = append(fxs, fx)
		}
	}
	res := &Result{IntakeVersion: version.Intake, BulwarkVersion: version.Bulwark, RuleTableVersion: version.RuleTable,
		Started: time.Now().UTC().Truncate(time.Second), Repeat: opts.Repeat}
	outs := make([]Outcome, len(fxs))
	firsts := make([]string, len(fxs))
	var secs []float64
	for attempt := 1; attempt <= opts.Repeat; attempt++ {
		for i, fx := range fxs {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			out := filepath.Join(opts.Out, fx.ID, fmt.Sprintf("run-%d", attempt))
			if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
				return nil, err
			}
			start := time.Now()
			r, err := opts.Runner(ctx, fx, out)
			d := math.Round(time.Since(start).Seconds()*10) / 10
			if opts.Log != nil {
				v := "error"
				if err == nil {
					v = r.Verdict
				}
				fmt.Fprintf(opts.Log, "intake bench: %s run %d: %s (%.1fs)\n", fx.ID, attempt, v, d)
			}
			if attempt == 1 {
				if err != nil {
					outs[i] = Outcome{Fixture: fx, Checks: []string{}, Error: err.Error()}
				} else {
					outs[i] = Score(fx, r)
					firsts[i] = stable(r)
				}
			}
			if err != nil {
				if attempt > 1 && outs[i].Error == "" {
					outs[i].Error = fmt.Sprintf("run %d: %v", attempt, err)
				}
				continue
			}
			outs[i].Seconds = append(outs[i].Seconds, d)
			secs = append(secs, d)
			if attempt > 1 && outs[i].Error == "" {
				same := stable(r) == firsts[i] && (outs[i].Reproducible == nil || *outs[i].Reproducible)
				outs[i].Reproducible = &same
			}
		}
	}
	res.Fixtures = outs
	for _, o := range outs {
		if o.Error != "" {
			res.Errors++
		}
		if o.Reproducible != nil {
			res.Reproducibility.N++
			if *o.Reproducible {
				res.Reproducibility.Same++
			}
		}
	}
	for _, set := range []string{SetTuning, SetHeldOut} {
		var det, blk, mal, fp, rev, ben int
		present := false
		for _, o := range outs {
			if o.Set != set {
				continue
			}
			present = true
			if o.Label == Malicious {
				mal++
				if o.Detected {
					det++
				}
				if o.Verdict == report.VerdictBlock {
					blk++
				}
			} else {
				ben++
				if o.HighFP {
					fp++
				} else if o.Flagged {
					rev++
				}
			}
		}
		if present {
			res.Sets = append(res.Sets, SetSummary{Set: set, Detection: rate(det, mal), Blocked: rate(blk, mal), HighFP: rate(fp, ben), BenignReview: rate(rev, ben)})
		}
	}
	res.Timing = timing(secs, RunTimeLimit)
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(opts.Out, ResultJSON), append(b, '\n'), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(opts.Out, ResultMD), []byte(Markdown(res)), 0o644); err != nil {
		return nil, err
	}
	return res, nil
}

// timing uses nearest-rank percentiles.
func timing(secs []float64, limit time.Duration) Timing {
	t := Timing{Runs: len(secs), Limit: limit.Seconds()}
	if len(secs) == 0 {
		return t
	}
	s := slices.Clone(secs)
	sort.Float64s(s)
	rank := func(p float64) float64 { return s[int(math.Ceil(p*float64(len(s))))-1] }
	t.P50, t.P95, t.Max = rank(0.50), rank(0.95), s[len(s)-1]
	t.Pass = t.Max < t.Limit
	return t
}

func prepareOut(dir string) error {
	if dir == "" {
		return errors.New("no output directory")
	}
	ents, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return os.MkdirAll(dir, 0o755)
	case err != nil:
		return err
	case len(ents) > 0:
		return fmt.Errorf("output directory %s is not empty", dir)
	}
	return nil
}

func pct(r Rate) string {
	if r.N == 0 {
		return "n/a (no fixtures)"
	}
	return fmt.Sprintf("%d/%d = %.0f %% (%.0f–%.0f %%)", r.Hits, r.N, 100*r.Rate, 100*r.Low, 100*r.High)
}

func yes(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// Markdown renders bench.md. Fixture text is the maintainer's, but it goes
// through termsafe like any other report text.
func Markdown(r *Result) string {
	var b strings.Builder
	esc := func(s string) string { return strings.ReplaceAll(termsafe.String(s), "|", `\|`) }
	fmt.Fprintf(&b, "# Tool Intake benchmark\n\n")
	fmt.Fprintf(&b, "Intake %s, Bulwark %s, rule table v%d, %s, %d run(s) per fixture.\n\n", esc(r.IntakeVersion), esc(r.BulwarkVersion), r.RuleTableVersion, r.Started.Format(time.RFC3339), r.Repeat)
	b.WriteString("A clean result on a lab fixture is not a safety guarantee for any real package. The corpus is small, so the intervals are wide: it shows the method works, not that a target rate is met (DESIGN.md §10.3).\n\n")
	b.WriteString("## Rates (Wilson 95 % intervals, first run of each fixture)\n\n")
	b.WriteString("| Set | Detection | Blocked | High-severity false positives | Benign sent to review |\n|---|---|---|---|---|\n")
	for _, s := range r.Sets {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", s.Set, pct(s.Detection), pct(s.Blocked), pct(s.HighFP), pct(s.BenignReview))
	}
	b.WriteString("\n**Detection** means the verdict is `block` or `review` and one of the fixture's expected checks fired at medium or high severity. **High-severity false positive** means a benign fixture got `block` or any high finding.\n\n")
	b.WriteString("## Run time (NFR-004)\n\n")
	fmt.Fprintf(&b, "%d runs: p50 %.1f s, p95 %.1f s, max %.1f s; limit %.0f s: **%s**.\n\n", r.Timing.Runs, r.Timing.P50, r.Timing.P95, r.Timing.Max, r.Timing.Limit, map[bool]string{true: "pass", false: "fail"}[r.Timing.Pass])
	if r.Reproducibility.N > 0 {
		fmt.Fprintf(&b, "## Reproducibility (NFR-005)\n\n%d of %d fixtures gave the same static findings and verdict on every run.\n\n", r.Reproducibility.Same, r.Reproducibility.N)
	}
	if r.Errors > 0 {
		fmt.Fprintf(&b, "**%d fixture(s) failed to run**; they count as missed or not flagged.\n\n", r.Errors)
	}
	b.WriteString("## Fixtures\n\n| Fixture | Set | Label | Technique | Verdict | Caught | Medium and high checks | Seconds | Same on rerun |\n|---|---|---|---|---|---|---|---|---|\n")
	for _, o := range r.Fixtures {
		caught := "—"
		switch {
		case o.Error != "":
			caught = "error: " + esc(o.Error)
		case o.Label == Malicious:
			caught = yes(o.Detected)
		case o.HighFP:
			caught = "**false positive**"
		}
		secs := make([]string, len(o.Seconds))
		for i, s := range o.Seconds {
			secs[i] = fmt.Sprintf("%.1f", s)
		}
		rep := "—"
		if o.Reproducible != nil {
			rep = yes(*o.Reproducible)
		}
		checks := strings.Join(o.Checks, ", ")
		if checks == "" {
			checks = "none"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", esc(o.ID), o.Set, o.Label, esc(o.Technique), esc(o.Verdict), caught, esc(checks), strings.Join(secs, ", "), rep)
	}
	return b.String()
}
