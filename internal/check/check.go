// Package check runs one intake from end to end (DESIGN.md §4.5, spec 008):
// fetch, static analysis (C1), dependency prefetch (C0), the sinkhole (C2),
// install (C3), run (C4), recompute (C5), then the verdict, the diff with
// the catalog baseline, and the run directory with the report.
//
// Each phase that can't run records why, so the report always lists every
// check that ran and every check that was skipped (FR-010, NFR-006).
package check

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"

	"github.com/1337-llama/tool-intake/internal/bundle"
	"github.com/1337-llama/tool-intake/internal/differ"
	"github.com/1337-llama/tool-intake/internal/engine"
	"github.com/1337-llama/tool-intake/internal/fetch"
	"github.com/1337-llama/tool-intake/internal/hostinfo"
	"github.com/1337-llama/tool-intake/internal/install"
	"github.com/1337-llama/tool-intake/internal/manifest"
	"github.com/1337-llama/tool-intake/internal/prefetch"
	"github.com/1337-llama/tool-intake/internal/procwatch"
	"github.com/1337-llama/tool-intake/internal/provenance"
	"github.com/1337-llama/tool-intake/internal/recompute"
	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/rundir"
	"github.com/1337-llama/tool-intake/internal/runphase"
	"github.com/1337-llama/tool-intake/internal/sandbox"
	"github.com/1337-llama/tool-intake/internal/script"
	"github.com/1337-llama/tool-intake/internal/sinkhole"
	"github.com/1337-llama/tool-intake/internal/static"
	"github.com/1337-llama/tool-intake/internal/subject"
	"github.com/1337-llama/tool-intake/internal/verdict"
	"github.com/1337-llama/tool-intake/internal/version"
)

// Pinned runtime images (DESIGN.md §5.7). The release pins intake-tools too.
const (
	NodeImage   = "node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070"
	PythonImage = "python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64"
)

// Options configure a run.
type Options struct {
	Request    subject.Request
	Out        string // run directory; must not exist or be empty
	Catalog    string // optional catalog working tree, for the baseline
	Script     *script.Script
	ToolsImage string
	Bulwark    string // host path of the pinned static linux/amd64 Bulwark
	// BulwarkSHA256 is the binary's hash, recorded in run.json; the CLI
	// checks it against version.BulwarkSHA256.
	BulwarkSHA256 string
	ExtraCA       string // optional CA bundle for C0 behind a TLS-intercepting proxy
	Fetch         fetch.Config
	Engine        *engine.Client
	Log           io.Writer // one progress line per phase; nil for none
	// TrustedRoot is the Sigstore trust root for provenance; nil fetches the
	// public-good root through TUF.
	TrustedRoot func() (root.TrustedMaterial, error)
	// Phase timeouts; zero means the §5.7 default.
	PrefetchTimeout, AnalyzeTimeout time.Duration
}

// Checks the report can list.
const (
	CheckFetch      = "fetch.integrity"
	CheckStatic     = "static.analyzer"
	CheckPrefetch   = "sandbox.prefetch"
	CheckInstall    = "sandbox.install"
	CheckRun        = "sandbox.run"
	CheckAnalyzers  = "bulwark.analyzers"
	CheckRecompute  = "integrity.recompute"
	CheckDiff       = "diff.baseline"
	CheckProvenance = "provenance"
)

type state struct {
	ctx     context.Context
	opts    Options
	eng     *engine.Client
	runID   string
	work    string
	man     *manifest.Manifest
	rep     *report.Report
	art     *fetch.Artifact
	stat    *static.Output
	eco     string // sandbox ecosystem: npm, pypi, or "" for none
	pkgName string
	deps    *prefetch.Result
	sk      *sandbox.Sinkhole
	ins     *install.Result
	c4, c5  *runphase.Result
	c5err   error
	events  []sinkhole.Event
	launch  []string
	sid     string
	fs      []report.Finding
}

func (s *state) logf(format string, a ...any) {
	if s.opts.Log != nil {
		fmt.Fprintf(s.opts.Log, "intake: "+format+"\n", a...)
	}
}

func (s *state) skip(id, reason string) {
	s.rep.ChecksSkipped = append(s.rep.ChecksSkipped, report.Skipped{ID: id, Reason: reason})
}

func (s *state) ran(id string) { s.rep.ChecksRun = append(s.rep.ChecksRun, id) }

func (s *state) add(fs ...report.Finding) { s.fs = append(s.fs, fs...) }

func (s *state) phase(name string, f func() (string, string)) {
	p := s.man.Begin(name, time.Now())
	status, detail := f()
	p.Finish(time.Now(), status, detail)
	s.logf("%s: %s %s", name, status, detail)
}

// Run performs one intake and writes the run directory. It returns the
// report; an error means no report could be written.
func Run(ctx context.Context, opts Options) (*report.Report, error) {
	if err := prepareOut(opts.Out); err != nil {
		return nil, err
	}
	runID, err := manifest.NewRunID(time.Now(), nil)
	if err != nil {
		return nil, err
	}
	work, err := os.MkdirTemp("", "intake-"+runID+"-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	s := &state{opts: opts, eng: opts.Engine, runID: runID, work: work}
	s.man = newManifest(runID, opts.Request.String())
	s.man.BulwarkSHA256 = opts.BulwarkSHA256
	s.rep = newReport(runID, opts.Request)
	defer func() { sandbox.Cleanup(context.WithoutCancel(ctx), s.eng, runID) }()

	s.host(ctx)
	if !s.fetch(ctx) {
		return s.finish()
	}
	s.ctx = ctx
	s.provenance()
	s.analyze(ctx)
	s.sandbox(ctx)
	s.diff()
	return s.finish()
}

func newManifest(runID, subj string) *manifest.Manifest {
	return &manifest.Manifest{RunID: runID, Subject: subj, IntakeVersion: version.Intake, BulwarkVersion: version.Bulwark,
		RuleTableVersion: version.RuleTable, Images: map[string]string{}, Phases: []*manifest.Phase{}, LimitsHit: []string{}}
}

func newReport(runID string, req subject.Request) *report.Report {
	return &report.Report{SchemaVersion: report.SchemaVersion, RunID: runID, IntakeVersion: version.Intake, RuleTableVersion: version.RuleTable,
		BulwarkVersion: version.Bulwark, Images: map[string]string{}, ChecksRun: []string{}, ChecksSkipped: []report.Skipped{},
		Findings: []report.Finding{}, Limits: []string{}, Dependencies: report.Dependencies{Refused: []string{}},
		Subject: report.Subject{Ecosystem: req.Ecosystem, Name: req.Name, Version: req.Version}}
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

func (s *state) host(ctx context.Context) {
	s.rep.Host = report.Host{OS: runtime.GOOS, Runtime: "unknown", Isolation: hostinfo.NotGuaranteed}
	v, err := s.eng.Version(ctx)
	if err == nil {
		s.rep.Host.Runtime = "docker-engine " + v.Version
		s.rep.Host.Isolation = hostinfo.Isolation(runtime.GOOS, v.OperatingSystem)
	}
	s.man.Isolation = s.rep.Host.Isolation
	for k, ref := range map[string]string{"tools": s.opts.ToolsImage} {
		if id, err := s.eng.ImageID(ctx, ref); err == nil {
			s.rep.Images[k] = id
		} else {
			s.rep.Images[k] = ref
		}
	}
}

func (s *state) fetch(ctx context.Context) bool {
	ok := false
	s.phase("fetch", func() (string, string) {
		a, err := fetch.Fetch(ctx, s.opts.Fetch, s.opts.Request, s.work)
		if err != nil {
			s.add(report.Finding{Check: "fetch.failed", Severity: report.SeverityHigh, Detail: err.Error()})
			s.skip(CheckFetch, "fetch failed: "+err.Error())
			return "failed", err.Error()
		}
		s.art = a
		s.rep.Subject.File = a.File
		s.rep.Subject.Integrity = a.Integrity
		s.ran(CheckFetch)
		ok = true
		return "ok", a.Integrity
	})
	if !ok {
		for _, c := range []string{CheckProvenance, CheckStatic, CheckPrefetch, CheckInstall, CheckRun, CheckAnalyzers, CheckRecompute, CheckDiff} {
			s.skip(c, "the subject could not be fetched")
		}
		s.rep.Provenance.Status = "not-checked"
	}
	return ok
}

func (s *state) provenance() {
	s.phase("provenance", func() (string, string) {
		cfg := provenance.Config{NPMRegistry: s.opts.Fetch.NPMRegistry, PyPIIndex: s.opts.Fetch.PyPIIndex, Client: s.opts.Fetch.Client, TrustedRoot: s.opts.TrustedRoot}
		r := provenance.Check(s.ctx, cfg, provenance.Input{Ecosystem: s.opts.Request.Ecosystem, Name: s.opts.Request.Name, Version: s.opts.Request.Version,
			File: s.art.File, Integrity: s.art.Integrity, Metadata: s.art.Metadata})
		s.rep.Provenance = r.Provenance
		for _, c := range r.Ran {
			s.ran(c)
		}
		s.rep.ChecksSkipped = append(s.rep.ChecksSkipped, r.Skipped...)
		s.add(r.Findings...)
		return r.Provenance.Status, r.Provenance.SignedBy
	})
}

func (s *state) analyze(ctx context.Context) {
	s.phase("analyze", func() (string, string) {
		kind := static.KindFor(s.opts.Request.Ecosystem, s.art.File)
		t := s.opts.AnalyzeTimeout
		if t == 0 {
			t = 30 * time.Second
		}
		s.stat = sandbox.Analyze(ctx, s.eng, s.opts.ToolsImage, s.runID, s.art.Path, kind, t)
		s.add(s.stat.Findings...)
		s.rep.ChecksSkipped = append(s.rep.ChecksSkipped, s.stat.Skipped...)
		s.rep.Dependencies.Count = s.stat.Manifest.DependencyCount
		if b, err := json.MarshalIndent(s.stat, "", "  "); err == nil {
			rundir.WriteFile(s.opts.Out, rundir.Static, b)
		}
		for _, f := range s.stat.Findings {
			if f.Check == "analyzer.failed" {
				s.skip(CheckStatic, "the analyzer failed: "+f.Detail)
				return "failed", f.Detail
			}
		}
		s.ran(CheckStatic)
		return "ok", fmt.Sprintf("%d findings", len(s.stat.Findings))
	})
}

// sandboxEcosystem decides how the subject is installed, if at all.
func (s *state) sandboxEcosystem() (string, string) {
	switch s.opts.Request.Ecosystem {
	case subject.NPM:
		s.pkgName = s.opts.Request.Name
		return prefetch.NPM, ""
	case subject.PyPI:
		s.pkgName = s.opts.Request.Name
		return prefetch.PyPI, ""
	}
	// dir: installed as an npm package when it has a package.json with a
	// name at its root; other directories get static analysis only.
	fi, err := os.Lstat(filepath.Join(s.opts.Request.Name, "package.json"))
	if err != nil || !fi.Mode().IsRegular() || s.stat == nil || s.stat.Manifest.Name == "" {
		return "", "dir: subjects other than npm packages (a package.json with a name at the root) are analyzed statically only in this version"
	}
	s.pkgName = s.stat.Manifest.Name
	tgz := filepath.Join(s.work, "dir-subject.tgz")
	if err := npmTarball(s.art.Path, tgz); err != nil {
		return "", "could not pack the directory as an npm package: " + err.Error()
	}
	s.art.Path, s.art.File = tgz, "dir-subject.tgz"
	return prefetch.NPM, ""
}

func (s *state) skipSandbox(reason string, from int) {
	order := []string{CheckPrefetch, CheckInstall, CheckRun, CheckAnalyzers, CheckRecompute}
	for _, c := range order[from:] {
		s.skip(c, reason)
	}
}

func (s *state) sandbox(ctx context.Context) {
	eco, why := s.sandboxEcosystem()
	if eco == "" {
		s.skipSandbox(why, 0)
		return
	}
	s.eco = eco
	image := NodeImage
	if eco == prefetch.PyPI {
		image = PythonImage
	}
	s.rep.Images["runtime"] = image
	sdist := eco == prefetch.PyPI && !strings.HasSuffix(s.art.File, ".whl")

	// C0
	ok := false
	s.phase("prefetch", func() (string, string) {
		cfg := prefetch.DefaultConfig(image)
		cfg.ExtraCA = s.opts.ExtraCA
		if s.opts.PrefetchTimeout != 0 {
			cfg.Timeout = s.opts.PrefetchTimeout
		}
		req := prefetch.Request{Ecosystem: eco, Name: s.pkgName, File: s.art.File, Artifact: s.art.Path, Sdist: sdist}
		if sdist && s.stat != nil {
			req.Requires = s.stat.Manifest.Dependencies
		}
		d, err := prefetch.Run(ctx, s.eng, s.runID, s.work, req, cfg)
		if d != nil {
			rundir.WriteFile(s.opts.Out, rundir.ProxyLog, rundir.JSONLines(d.Proxy))
		}
		if err != nil {
			detail := err.Error()
			if d != nil && d.Output != "" {
				detail += ": " + d.Output
			}
			s.add(report.Finding{Check: "prefetch.failed", Phase: "install", Severity: report.SeverityMedium, Detail: "dependency prefetch failed; the subject was not installed", Evidence: detail})
			return "failed", err.Error()
		}
		s.deps = d
		s.rep.Dependencies.Count = d.Count
		s.rep.Dependencies.Lockfile = d.LockName
		rundir.WriteFile(s.opts.Out, d.LockName, d.Lock)
		if len(d.Refused) > 0 {
			s.rep.Dependencies.Refused = d.Refused
			s.add(report.Finding{Check: "prefetch.refused", Phase: "install", Severity: report.SeverityMedium, Detail: fmt.Sprintf("%d dependencies are not plain registry packages; the subject was not installed", len(d.Refused)), Evidence: strings.Join(d.Refused, ", ")})
			return "failed", "refused dependencies"
		}
		ok = true
		return "ok", fmt.Sprintf("%d dependencies", d.Count)
	})
	if !ok {
		s.skip(CheckPrefetch, "see the prefetch finding")
		s.skipSandbox("the dependency prefetch did not succeed", 1)
		return
	}
	s.ran(CheckPrefetch)

	// C2 and C3
	sk, err := sandbox.StartSinkhole(ctx, s.eng, s.opts.ToolsImage, s.runID, 10*time.Second)
	if err != nil {
		s.add(report.Finding{Check: "sandbox.failed", Phase: "install", Severity: report.SeverityMedium, Detail: "the sinkhole did not start: " + err.Error()})
		s.skipSandbox("the sinkhole did not start", 1)
		return
	}
	s.sk = sk
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		ev, err := sk.Stop(context.WithoutCancel(ctx))
		s.events = ev
		if err != nil {
			s.add(report.Finding{Check: "sandbox.failed", Severity: report.SeverityMedium, Detail: "the sinkhole log could not be read: " + err.Error()})
		}
		rundir.WriteFile(s.opts.Out, rundir.Sinkhole, rundir.JSONLines(ev))
	}
	defer stop()

	installed := false
	s.phase("install", func() (string, string) {
		r, err := install.Run(ctx, s.eng, s.runID, sk, install.Request{Ecosystem: eco, File: s.art.File, Sdist: sdist, Artifact: s.art.Path, Deps: s.deps, Bulwark: s.opts.Bulwark}, install.DefaultConfig(image))
		s.ins = r
		if err != nil {
			s.add(report.Finding{Check: "install.failed", Phase: "install", Severity: report.SeverityMedium, Detail: err.Error()})
			return "failed", err.Error()
		}
		if r.DiskLimitHit {
			s.man.LimitsHit = append(s.man.LimitsHit, "install.disk")
			return "limit", r.DiskWatch
		}
		if r.Image == "" {
			return "failed", fmt.Sprintf("exit %d", r.ExitCode)
		}
		installed = true
		return "ok", ""
	})
	s.ran(CheckInstall)
	if !installed {
		stop()
		s.installFindings()
		s.skipSandbox("the install did not succeed", 2)
		return
	}

	// C4
	launch, err := script.LaunchCommand(s.opts.Script, eco, s.pkgName, s.stat.Manifest.Bin)
	if err != nil {
		stop()
		s.installFindings()
		s.add(report.Finding{Check: "run.no_launch", Phase: "run", Severity: report.SeverityMedium, Detail: "no launch command: the package declares no command and the script gives none"})
		s.skipSandbox("no launch command", 2)
		return
	}
	s.launch = launch
	s.sid = runphase.ServerID(eco, s.pkgName)
	s.phase("run", func() (string, string) {
		r, err := runphase.Run(ctx, s.eng, s.runID, sk, runphase.Request{Image: s.ins.Image, ServerID: s.sid, Launch: launch, Script: s.opts.Script}, runphase.DefaultConfig())
		s.c4 = r
		if err != nil {
			s.add(report.Finding{Check: "run.failed", Phase: "run", Severity: report.SeverityMedium, Detail: err.Error()})
			return "failed", err.Error()
		}
		return "ok", fmt.Sprintf("revision %s", r.Session.Revision)
	})
	stop()
	s.installFindings()
	if s.c4 == nil || s.c4.Session == nil {
		s.skipSandbox("the run phase did not start", 2)
		return
	}
	s.ran(CheckRun)
	s.add(runphase.Findings(s.c4, s.events, s.opts.Script)...)
	s.writeRunEvidence()

	// C5
	s.phase("recompute", func() (string, string) {
		r, err := recompute.Run(ctx, s.eng, s.runID, recompute.Request{Image: s.opts.ToolsImage, Bulwark: s.opts.Bulwark, ServerID: s.sid,
			Transcript: runphase.Transcript(s.c4.Session.Transcript), Script: s.opts.Script, WorkDir: s.work}, runphase.DefaultConfig())
		s.c5, s.c5err = r, err
		if err != nil {
			return "failed", err.Error()
		}
		return "ok", ""
	})
	rf := recompute.Findings(s.c4, s.c5, s.c5err)
	s.add(rf...)
	failed := false
	for _, f := range rf {
		failed = failed || f.Check == "recompute.failed"
	}
	if failed {
		s.skip(CheckRecompute, "the recompute did not produce an observation")
		s.skip(CheckAnalyzers, "the recompute did not produce an observation")
		return
	}
	s.ran(CheckRecompute)
	s.ran(CheckAnalyzers)
	rundir.WriteFile(s.opts.Out, rundir.Fingerprints, s.c5.Fingerprints)
	rundir.WriteFile(s.opts.Out, rundir.Observed, s.c5.Observed)
	rundir.WriteFile(s.opts.Out, rundir.Launch, []byte(launchText(eco, s.deps.LockName, launch)))
	// The rest of the handoff bundle (§6.3): suggestions only (T-08).
	rundir.WriteFile(s.opts.Out, bundle.BulwarkVersion, bundle.WriteVersion())
	if cfg, err := bundle.SuggestConfig(s.sid, s.c5.Observed); err == nil {
		rundir.WriteFile(s.opts.Out, bundle.SuggestedConfig, cfg)
	}
	rundir.WriteFile(s.opts.Out, bundle.SuggestedDeny, bundle.SuggestDeny(s.sid, s.runID, sinkhole.InWindow(s.events, s.c4.Start, s.c4.End), s.opts.Script))
	s.bulwarkFindings()
}

func (s *state) installFindings() {
	if s.ins == nil {
		return
	}
	s.add(install.Findings(s.ins, s.events)...)
	b, _ := json.MarshalIndent(nonNil(s.ins.Writes), "", "  ")
	rundir.WriteFile(s.opts.Out, rundir.InstallFSDiff, b)
}

func nonNil[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

type phaseProc struct {
	Phase string `json:"phase"`
	procwatch.Proc
}

func (s *state) writeRunEvidence() {
	var ps []phaseProc
	if s.ins != nil {
		for _, p := range s.ins.Procs {
			ps = append(ps, phaseProc{"install", p})
		}
	}
	for _, p := range s.c4.Procs {
		ps = append(ps, phaseProc{"run", p})
	}
	rundir.WriteFile(s.opts.Out, rundir.Processes, rundir.JSONLines(ps))
	rundir.WriteFile(s.opts.Out, rundir.Transcript, runphase.Transcript(s.c4.Session.Transcript))
	if len(s.c4.Fingerprints) > 0 {
		rundir.WriteFile(s.opts.Out, rundir.C4Fingerprints, s.c4.Fingerprints)
	}
	if len(s.c4.Observed) > 0 {
		rundir.WriteFile(s.opts.Out, rundir.C4Observed, s.c4.Observed)
	}
	s.rep.Observed.ProcessSamplingMS = int(procwatch.DefaultInterval.Milliseconds())
}

// bulwarkFindings reports Bulwark's analyzer findings from C5's listing,
// and counts what the server offers.
func (s *state) bulwarkFindings() {
	var l struct {
		Items []struct {
			Kind        string `json:"kind"`
			Name        string `json:"name"`
			Findings    int    `json:"findings"`
			MaxSeverity string `json:"max_severity"`
		} `json:"items"`
	}
	if json.Unmarshal(s.c5.Fingerprints, &l) != nil {
		return
	}
	for _, it := range l.Items {
		switch it.Kind {
		case "tool":
			s.rep.Observed.Tools++
		case "prompt":
			s.rep.Observed.Prompts++
		case "resource_template":
			s.rep.Observed.ResourceTemplates++
		}
		if it.Findings == 0 {
			continue
		}
		sev := it.MaxSeverity
		if sev != report.SeverityHigh && sev != report.SeverityMedium {
			sev = report.SeverityLow
		}
		s.add(report.Finding{Check: "bulwark.analyzers", Phase: "recompute", Severity: sev,
			Detail:   fmt.Sprintf("Bulwark's analyzers flagged the %s %q (%d findings)", strings.ReplaceAll(it.Kind, "_", " "), it.Name, it.Findings),
			Evidence: rundir.Observed})
	}
}

func launchText(eco, lock string, launch []string) string {
	var b strings.Builder
	b.WriteString("# How Tool Intake installed and started this server (informational).\n")
	if eco == prefetch.NPM {
		fmt.Fprintf(&b, "# install: npm ci --offline from %s, scripts on\n", lock)
	} else {
		fmt.Fprintf(&b, "# install: pip install --no-index --require-hashes -r %s\n", lock)
	}
	q := make([]string, len(launch))
	for i, a := range launch {
		q[i] = shellQuote(a)
	}
	b.WriteString(strings.Join(q, " ") + "\n")
	return b.String()
}

func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./=:@") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (s *state) current() *rundir.Run {
	r := &rundir.Run{Report: s.rep, Static: s.stat, Events: s.events}
	if s.c5 != nil {
		r.Observed = s.c5.Observed
	}
	if s.deps != nil {
		r.Lock, r.LockName = s.deps.Lock, s.deps.LockName
	}
	return r
}

func (s *state) diff() {
	if s.opts.Catalog == "" || s.opts.Request.Ecosystem == subject.Dir {
		s.skip(CheckDiff, "no catalog given")
		return
	}
	s.phase("diff", func() (string, string) {
		dir, v, err := differ.Baseline(s.opts.Catalog, s.opts.Request.Ecosystem, s.opts.Request.Name, s.opts.Request.Version)
		if err != nil {
			s.skip(CheckDiff, "baseline not readable: "+err.Error())
			s.add(report.Finding{Check: "diff.failed", Severity: report.SeverityMedium, Detail: err.Error()})
			return "failed", err.Error()
		}
		s.ran(CheckDiff)
		if dir == "" {
			return "ok", "no baseline"
		}
		base, err := rundir.Load(dir)
		if err != nil {
			s.add(report.Finding{Check: "diff.failed", Severity: report.SeverityMedium, Detail: "baseline " + v + " not readable: " + err.Error()})
			return "failed", err.Error()
		}
		rel := path.Join(s.opts.Request.Ecosystem, s.opts.Request.Name, v)
		s.rep.Diff.Baseline = &rel
		s.rep.Diff.Changes = differ.Diff(base, s.current())
		return "ok", fmt.Sprintf("%d changes from %s", len(s.rep.Diff.Changes), v)
	})
}

var phaseOrder = map[string]int{"": 0, "static": 1, "install": 2, "run": 3, "recompute": 4}

func (s *state) finish() (*report.Report, error) {
	// Stable order: by phase, then as produced; IDs follow that order.
	fs := s.fs
	sorted := make([]report.Finding, 0, len(fs))
	for p := 0; p <= 4; p++ {
		for _, f := range fs {
			if phaseOrder[f.Phase] == p {
				sorted = append(sorted, f)
			}
		}
	}
	for i := range sorted {
		sorted[i].ID = fmt.Sprintf("F-%d", i+1)
	}
	s.rep.Findings = sorted
	v, reasons := verdict.Default().Evaluate(verdict.Input{Findings: sorted, Provenance: s.rep.Provenance.Status,
		Refused: len(s.rep.Dependencies.Refused), DiffChanges: len(s.rep.Diff.Changes), Isolation: s.rep.Host.Isolation})
	s.rep.Verdict, s.rep.VerdictReasons = v, reasons
	if s.rep.Observed.ProcessSamplingMS == 0 && s.ins != nil {
		s.rep.Observed.ProcessSamplingMS = int(procwatch.DefaultInterval.Milliseconds())
	}
	if s.opts.Script == nil {
		s.rep.Limits = append(s.rep.Limits, "No per-subject script: no tools were called, only listed.")
	}
	if s.eco != "" {
		s.rep.Limits = append(s.rep.Limits, "The sandbox has no network: behavior that needs a reachable server may not appear.")
	}
	s.man.Images = s.rep.Images
	if err := s.rep.Validate(); err != nil {
		return s.rep, fmt.Errorf("report does not validate: %w", err)
	}
	b, err := json.MarshalIndent(s.rep, "", "  ")
	if err != nil {
		return s.rep, err
	}
	if err := rundir.WriteFile(s.opts.Out, rundir.Report, append(b, '\n')); err != nil {
		return s.rep, err
	}
	var md bytes.Buffer
	if err := report.RenderMarkdown(&md, s.rep); err != nil {
		return s.rep, err
	}
	if err := rundir.WriteFile(s.opts.Out, rundir.ReportMD, md.Bytes()); err != nil {
		return s.rep, err
	}
	return s.rep, manifest.WriteAtomic(filepath.Join(s.opts.Out, rundir.Manifest), s.man)
}

// npmTarball repacks a dir: subject's deterministic tar as an npm tarball
// (gzip, every entry under package/). Only directories and regular files
// are kept, as npm pack does; nothing is extracted to disk.
func npmTarball(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(out)
	tw := tar.NewWriter(gz)
	tr := tar.NewReader(in)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			out.Close()
			return err
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir {
			continue
		}
		name := path.Clean(h.Name)
		if name == "." || strings.HasPrefix(name, "../") || path.IsAbs(name) {
			continue
		}
		nh := &tar.Header{Name: "package/" + name, Mode: h.Mode, Size: h.Size, Typeflag: h.Typeflag, ModTime: time.Unix(0, 0), Format: tar.FormatPAX}
		if h.Typeflag == tar.TypeDir {
			nh.Name += "/"
			nh.Size = 0
		}
		if err := tw.WriteHeader(nh); err != nil {
			out.Close()
			return err
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := io.Copy(tw, tr); err != nil {
				out.Close()
				return err
			}
		}
	}
	if err := tw.Close(); err != nil {
		out.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
