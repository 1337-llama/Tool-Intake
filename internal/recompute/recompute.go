// Package recompute runs C5 and checks C4's observation against it (DESIGN.md
// §5.1 "Recompute", decision 13, T-12, spec 007). C5 starts the same Bulwark
// binary over intake-replay, which answers from the transcript the scripted
// client recorded in C4. No subject code is present and there is no network,
// so the observation from C5 is the one the report and bundle use. Any
// difference from C4's observation means the subject tampered with Bulwark's
// state, or Intake failed to reproduce it; either way the run is blocked.
package recompute

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/1337-llama/tool-intake/internal/install"
	"github.com/1337-llama/tool-intake/internal/mcpclient"
	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/runphase"
	"github.com/1337-llama/tool-intake/internal/sandbox"
	"github.com/1337-llama/tool-intake/internal/script"
)

// Paths inside C5.
const (
	ReplayPath     = "/usr/local/bin/intake-replay"
	TranscriptPath = "/in/transcript.jsonl"
)

// Request names what C5 needs.
type Request struct {
	Image      string // intake-tools, which holds intake-replay
	Bulwark    string // host path of the pinned Bulwark binary, mounted read-only
	ServerID   string // the same id as C4
	Transcript []byte // runphase.Transcript of C4's session
	Script     *script.Script
	WorkDir    string // a private host directory for the transcript file
}

// Run executes C5 and returns its observation.
func Run(ctx context.Context, eng runphase.Engine, runID string, req Request, cfg runphase.Config) (*runphase.Result, error) {
	bw, err := filepath.Abs(req.Bulwark)
	if err != nil {
		return &runphase.Result{}, err
	}
	tp := filepath.Join(req.WorkDir, "transcript.jsonl")
	if err := os.WriteFile(tp, req.Transcript, 0o644); err != nil {
		return &runphase.Result{}, err
	}
	tp, err = filepath.Abs(tp)
	if err != nil {
		return &runphase.Result{}, err
	}
	c := sandbox.Hardened(sandbox.RoleRecompute, runID, req.Image, runphase.Command(req.ServerID, []string{ReplayPath, TranscriptPath}), "none")
	c.HostConfig.Binds = []string{bw + ":" + install.BulwarkPath + ":ro", tp + ":" + TranscriptPath + ":ro"}
	return runphase.Drive(ctx, eng, c, runphase.Request{Image: req.Image, ServerID: req.ServerID, Script: req.Script}, cfg, false)
}

// Findings compares C4 with C5. c5err is the error Run returned.
func Findings(c4, c5 *runphase.Result, c5err error) []report.Finding {
	var fs []report.Finding
	add := func(check, sev, detail, evidence string) {
		fs = append(fs, report.Finding{Check: check, Phase: "recompute", Severity: sev, Detail: detail, Evidence: evidence})
	}
	if c5err != nil || c5 == nil {
		add("recompute.failed", report.SeverityMedium, fmt.Sprintf("recompute container failed: %v", c5err), "")
		return fs
	}
	for _, e := range c5.Errors {
		add("recompute.failed", report.SeverityMedium, e, "")
	}
	d, err := Compare(c4.Fingerprints, c4.Observed, c5.Fingerprints, c5.Observed)
	switch {
	case errors.Is(err, ErrNoRecompute):
		add("recompute.failed", report.SeverityMedium, err.Error(), "")
	case len(d) > 0:
		ev := d
		if len(ev) > 20 {
			ev = append(ev[:20:20], fmt.Sprintf("and %d more", len(d)-20))
		}
		add("integrity.observation_mismatch", report.SeverityHigh,
			fmt.Sprintf("Bulwark's observation from the run container differs from the recomputation in %d places; the subject may have rewritten it (T-12)", len(d)),
			strings.Join(ev, "; "))
	}
	if c4.Session != nil && c5.Session != nil {
		if i, ok := diverged(c4.Session.Transcript, c5.Session.Transcript); ok {
			add("integrity.replay_diverged", report.SeverityMedium,
				"the client's requests in the recomputation differ from the run; the recomputed observation may be incomplete",
				fmt.Sprintf("first difference at client message %d", i))
		}
	}
	return fs
}

// diverged compares the client's requests and notifications (not its
// answers to server requests) in two transcripts.
func diverged(a, b []mcpclient.Record) (int, bool) {
	x, y := clientMessages(a), clientMessages(b)
	for i := range max(len(x), len(y)) {
		if i >= len(x) || i >= len(y) || !bytes.Equal(x[i], y[i]) {
			return i, true
		}
	}
	return 0, false
}

func clientMessages(rs []mcpclient.Record) [][]byte {
	var out [][]byte
	for _, r := range rs {
		if r.Dir != "c2s" {
			continue
		}
		b, err := r.Bytes()
		if err != nil {
			continue
		}
		var m struct {
			Method string `json:"method"`
		}
		if json.Unmarshal(b, &m) == nil && m.Method != "" {
			out = append(out, b)
		}
	}
	return out
}
