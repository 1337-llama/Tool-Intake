// Package runphase runs the run phase in container C4 (DESIGN.md §4.2,
// §5.1, §5.9, spec 006): the installed subject starts under
// `bulwark wrap --mode warn` from the run image I1, read-only, in the
// sinkhole's namespace; the scripted client drives one MCP session over the
// attached stdio and keeps the transcript. Bulwark's observation from C4
// is collected as evidence only: the subject could have rewritten it
// (T-12), so spec 007 recomputes it in C5.
package runphase

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/1337-llama/tool-intake/internal/engine"
	"github.com/1337-llama/tool-intake/internal/install"
	"github.com/1337-llama/tool-intake/internal/mcpclient"
	"github.com/1337-llama/tool-intake/internal/procwatch"
	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/sandbox"
	"github.com/1337-llama/tool-intake/internal/script"
	"github.com/1337-llama/tool-intake/internal/sinkhole"
)

// Paths inside C4.
const (
	StateDir   = sandbox.ScratchDir + "/bulwark"
	ConfigPath = "/opt/intake/bulwark.yaml" // absent on purpose: Bulwark's defaults
)

// MaxObservation caps what is read back from Bulwark (its listing cap).
const MaxObservation = 16 << 20

// Engine is what the run phase needs from the orchestrator.
type Engine interface {
	sandbox.Engine
	Attach(ctx context.Context, id string, maxErr int) (*engine.Attached, error)
	Exec(ctx context.Context, id, user string, cmd []string, max int) (engine.Output, int, error)
}

// Config holds the phase settings.
type Config struct {
	Timeout  time.Duration // §5.7: 45 s for the session
	Interval time.Duration // process polling
	Client   mcpclient.Options
}

// DefaultConfig returns the §5.7 defaults.
func DefaultConfig() Config {
	return Config{Timeout: 45 * time.Second, Interval: procwatch.DefaultInterval, Client: mcpclient.DefaultOptions}
}

// Request names what to run.
type Request struct {
	Image    string   // I1
	ServerID string   // Bulwark server id (ServerID)
	Launch   []string // the subject's command inside I1
	Script   *script.Script
}

// Result is what the run phase observed.
type Result struct {
	Session      *mcpclient.Result
	Fingerprints []byte // C4's `bulwark tools list --json`: untrusted evidence
	Observed     []byte // C4's pins/<id>.observed.json: untrusted evidence
	BulwarkLog   string // Bulwark's stderr tail
	ExitCode     int
	Procs        []procwatch.Proc
	Launch       []string
	Recording    string
	Start, End   time.Time
	Errors       []string // collection problems, reported as findings
}

var idRe = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// ServerID derives Bulwark's server id from the subject, for example
// "npm.example.mcp-notes" for @example/mcp-notes.
func ServerID(ecosystem, name string) string {
	n := strings.TrimPrefix(name, "@")
	n = strings.ReplaceAll(n, "/", ".")
	return ecosystem + "." + strings.Trim(idRe.ReplaceAllString(n, "-"), ".-")
}

// Command is C4's command line.
func Command(serverID string, launch []string) []string {
	return append([]string{install.BulwarkPath, "wrap", "--mode", "warn", "--server-id", serverID, "--state-dir", StateDir, "--config", ConfigPath, "--"}, launch...)
}

// Run executes C4 in the sinkhole's namespace.
func Run(ctx context.Context, eng Engine, runID string, sk *sandbox.Sinkhole, req Request, cfg Config) (*Result, error) {
	c := sandbox.Hardened(sandbox.RoleRun, runID, req.Image, Command(req.ServerID, req.Launch), sk.NetworkMode())
	res, err := Drive(ctx, eng, c, req, cfg, true)
	res.Launch = req.Launch
	return res, err
}

// Drive starts a prepared run or recompute container under Bulwark, drives
// the scripted session over its stdio, and reads Bulwark's view with exec
// before closing stdin. With watch set it records processes.
func Drive(ctx context.Context, eng Engine, c engine.Config, req Request, cfg Config, watch bool) (*Result, error) {
	res := &Result{}
	for i, e := range c.Env {
		if strings.HasPrefix(e, "HOME=") {
			c.Env[i] = "HOME=" + sandbox.ScratchDir
		}
	}
	c.OpenStdin, c.StdinOnce, c.AttachStdin, c.AttachStdout, c.AttachStderr = true, true, true, true, true
	id, err := sandbox.Create(ctx, eng, c)
	if err != nil {
		return res, err
	}
	bg := context.WithoutCancel(ctx)
	defer eng.Remove(bg, id)
	att, err := eng.Attach(ctx, id, 64<<10)
	if err != nil {
		return res, err
	}
	defer att.Close()
	res.Recording = "not recorded"
	res.Start = time.Now()
	if err := eng.Start(ctx, id); err != nil {
		return res, err
	}
	var w *procwatch.Watcher
	if watch {
		if dir, err := procwatch.CgroupDir(id); err == nil {
			w = procwatch.Watch(dir, cfg.Interval)
			res.Recording = fmt.Sprintf("cgroup polling every %d ms; shorter-lived processes can be missed", cfg.Interval.Milliseconds())
		} else {
			res.Recording = "not recorded: " + err.Error()
		}
	}

	sctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	var calls []mcpclient.Call
	if req.Script != nil {
		calls = req.Script.Calls
	}
	res.Session = mcpclient.Run(sctx, att.Stdout, att, calls, cfg.Client)
	cancel()
	// Stop recording before Intake's own exec calls below.
	if w != nil {
		res.Procs, _ = w.Stop()
	}

	// Read Bulwark's view while the container still runs: its state is on
	// a tmpfs that disappears when the container stops.
	o, code, err := eng.Exec(ctx, id, sandbox.Unprivileged, []string{install.BulwarkPath, "tools", "list", "--server-id", req.ServerID, "--state-dir", StateDir, "--json"}, MaxObservation)
	switch {
	case err != nil:
		res.Errors = append(res.Errors, "bulwark tools list: "+err.Error())
	// 3 means "some item needs review", which is expected before approval.
	case (code != 0 && code != 3) || o.Truncated:
		res.Errors = append(res.Errors, fmt.Sprintf("bulwark tools list exited %d (truncated %v): %.300s", code, o.Truncated, o.Stderr))
	default:
		res.Fingerprints = o.Stdout
	}
	o, code, err = eng.Exec(ctx, id, sandbox.Unprivileged, []string{"cat", StateDir + "/pins/" + req.ServerID + ".observed.json"}, MaxObservation)
	if err == nil && code == 0 && !o.Truncated {
		res.Observed = o.Stdout
	} else {
		res.Errors = append(res.Errors, fmt.Sprintf("observation file not readable (exit %d)", code))
	}

	att.CloseStdin()
	wctx, wcancel := context.WithTimeout(ctx, 10*time.Second)
	code, err = eng.Wait(wctx, id)
	wcancel()
	if err != nil {
		eng.Kill(bg, id)
		code, _ = eng.Wait(bg, id)
	}
	res.End = time.Now()
	res.ExitCode = code
	errb, _ := att.Stderr()
	if len(errb) > 4000 {
		errb = errb[len(errb)-4000:]
	}
	res.BulwarkLog = string(errb)
	return res, nil
}

// Findings turns the run-phase observation into report findings. Network
// attempts are high unless the script expects the destination (then low);
// session problems are medium; processes beyond the launch are low.
func Findings(res *Result, events []sinkhole.Event, s *script.Script) []report.Finding {
	var fs []report.Finding
	add := func(check, sev, detail, evidence string) {
		fs = append(fs, report.Finding{Check: check, Phase: "run", Severity: sev, Detail: detail, Evidence: evidence})
	}
	if res.Session != nil {
		fs = append(fs, res.Session.Findings...)
		for _, c := range res.Session.Calls {
			if !c.OK {
				add("run.call_failed", report.SeverityLow, "sample call failed: "+c.Detail, c.Tool)
			}
		}
	}
	for _, e := range res.Errors {
		add("run.collection_failed", report.SeverityMedium, e, "")
	}
	for _, e := range sinkhole.InWindow(events, res.Start, res.End) {
		host := e.OrigDst
		if e.Name != "" {
			host = e.Name
		}
		switch e.Proto {
		case sinkhole.ProtoDNS:
			if s.Expected(e.Name, 0) || expectedName(s, e.Name) {
				add("run.network", report.SeverityLow, "expected DNS lookup", e.QType+" "+e.Name)
			} else {
				add("run.network", report.SeverityHigh, "unexpected DNS lookup during the session", e.QType+" "+e.Name)
			}
		case sinkhole.ProtoTCP:
			ev := fmt.Sprintf("%s:%d", host, e.OrigPort)
			if e.Name != "" {
				ev += " (" + e.OrigDst + ")"
			}
			if s.Expected(host, e.OrigPort) {
				add("run.network", report.SeverityLow, "expected connection attempt", ev)
			} else {
				add("run.network", report.SeverityHigh, "unexpected connection attempt during the session", ev)
			}
		case sinkhole.ProtoUDP:
			add("run.network", report.SeverityHigh, "UDP datagram during the session", fmt.Sprintf("%d bytes", e.BytesIn))
		case sinkhole.ProtoLimit:
			add("run.network", report.SeverityHigh, e.Detail, "")
		}
	}
	listed := map[string]bool{}
	for _, p := range res.Procs {
		cmd := p.Cmdline
		if cmd == "" {
			cmd = p.Comm
		}
		if strings.HasPrefix(cmd, install.BulwarkPath) || isLaunch(cmd, res.Launch) || listed[cmd] || len(listed) >= 50 {
			continue
		}
		listed[cmd] = true
		add("run.process", report.SeverityLow, "process during the session: "+p.Comm, cmd)
	}
	return fs
}

func expectedName(s *script.Script, name string) bool {
	if s == nil {
		return false
	}
	for _, d := range s.ExpectedDestinations {
		h, _, _ := strings.Cut(d, ":")
		if strings.EqualFold(h, name) {
			return true
		}
	}
	return false
}

// Transcript encodes the session transcript as JSON Lines (evidence).
func Transcript(rs []mcpclient.Record) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, r := range rs {
		enc.Encode(r)
	}
	return b.Bytes()
}

// isLaunch reports whether cmd is the launch command itself (possibly
// through an interpreter, as npm bin scripts run under node).
func isLaunch(cmd string, launch []string) bool {
	if len(launch) == 0 {
		return false
	}
	l := strings.Join(launch, " ")
	return cmd == l || strings.HasSuffix(cmd, " "+l)
}
