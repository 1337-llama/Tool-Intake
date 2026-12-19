package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"github.com/1337-llama/tool-intake/internal/check"
	"github.com/1337-llama/tool-intake/internal/differ"
	"github.com/1337-llama/tool-intake/internal/engine"
	"github.com/1337-llama/tool-intake/internal/provenance"
	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/rundir"
	"github.com/1337-llama/tool-intake/internal/script"
	"github.com/1337-llama/tool-intake/internal/subject"
	"github.com/1337-llama/tool-intake/internal/termsafe"
)

func init() {
	commands["check"] = cmdCheck
	commands["diff"] = cmdDiff
}

// runCheck is replaced in tests.
var runCheck = check.Run

// defaultBulwark looks for the pinned Bulwark next to the intake binary,
// then where `make bulwark` puts it.
func defaultBulwark() string {
	if v := os.Getenv("INTAKE_BULWARK"); v != "" {
		return v
	}
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), "bulwark")
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return filepath.Join("bin", "linux-amd64", "bulwark")
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// cmdCheck runs one intake (spec 008). Exit 3 when the verdict is block.
func cmdCheck(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intake check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	catalog := fs.String("catalog", "", "catalog working tree, for the baseline diff")
	scriptPath := fs.String("script", "", "per-subject script (YAML, version 1)")
	out := fs.String("out", "", "run directory to write (default intake-runs/<run time>)")
	bulwark := fs.String("bulwark", defaultBulwark(), "pinned static linux/amd64 bulwark binary")
	tools := fs.String("tools-image", envOr("INTAKE_TOOLS_IMAGE", "intake-tools:dev"), "intake-tools image")
	extraCA := fs.String("extra-ca", os.Getenv("INTAKE_EXTRA_CA"), "CA bundle for the prefetch behind a TLS-intercepting proxy")
	trustedRoot := fs.String("trusted-root", os.Getenv("INTAKE_SIGSTORE_TRUSTED_ROOT"), "Sigstore trusted_root.json (default: the public-good root, fetched through TUF)")
	// Flags may follow the subject.
	var pos []string
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			return ExitUsage
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(pos) != 1 {
		fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	req, err := subject.Parse(pos[0])
	if err != nil {
		fmt.Fprintln(stderr, "intake check:", err)
		if errors.Is(err, subject.ErrUsage) {
			return ExitUsage
		}
		return ExitError
	}
	var s *script.Script
	if *scriptPath != "" {
		if s, err = script.Load(*scriptPath); err != nil {
			fmt.Fprintln(stderr, "intake check:", err)
			return ExitUsage
		}
	}
	if *out == "" {
		*out = filepath.Join("intake-runs", time.Now().UTC().Format("2006-01-02T15-04-05Z"))
	}
	if fi, err := os.Stat(*bulwark); err != nil || !fi.Mode().IsRegular() {
		fmt.Fprintf(stderr, "intake check: Bulwark binary %q not found (build it with `make bulwark`, or pass --bulwark)\n", *bulwark)
		return ExitError
	}
	sock, err := engine.SocketFromEnv()
	if err != nil {
		fmt.Fprintln(stderr, "intake check:", err)
		return ExitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	opts := check.Options{Request: req, Out: *out, Catalog: *catalog, Script: s, ToolsImage: *tools,
		Bulwark: *bulwark, ExtraCA: *extraCA, Engine: engine.New(sock), Log: stderr}
	if *trustedRoot != "" {
		opts.TrustedRoot = provenance.FileRoot(*trustedRoot)
	}
	r, err := runCheck(ctx, opts)
	if err != nil {
		fmt.Fprintln(stderr, "intake check:", err)
		return ExitError
	}
	fmt.Fprintf(stdout, "%s: %s\nreport: %s\n", termsafe.String(req.String()), report.VerdictText(r.Verdict), filepath.Join(*out, rundir.ReportMD))
	for _, reason := range r.VerdictReasons {
		fmt.Fprintf(stdout, "  %s\n", termsafe.String(reason))
	}
	if r.Verdict == report.VerdictBlock {
		return ExitBlock
	}
	return ExitOK
}

// cmdDiff compares a run directory with another or with its catalog
// baseline (DESIGN.md §6.1, §5.11).
func cmdDiff(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intake diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	against := fs.String("against", "", "run directory to compare with")
	catalog := fs.String("catalog", "", "catalog working tree; the baseline is the highest other approved version")
	var pos []string
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			return ExitUsage
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(pos) != 1 || (*against == "") == (*catalog == "") {
		fmt.Fprintln(stderr, "usage: intake diff <run-dir> (--against <run-dir> | --catalog DIR)")
		return ExitUsage
	}
	cur, err := rundir.Load(pos[0])
	if err != nil {
		fmt.Fprintln(stderr, "intake diff:", err)
		return ExitError
	}
	base := *against
	if base == "" {
		s := cur.Report.Subject
		base, _, err = differ.Baseline(*catalog, s.Ecosystem, s.Name, s.Version)
		if err != nil {
			fmt.Fprintln(stderr, "intake diff:", err)
			return ExitError
		}
		if base == "" {
			fmt.Fprintln(stdout, "no baseline: the catalog has no other approved version of this package")
			return ExitOK
		}
	}
	old, err := rundir.Load(base)
	if err != nil {
		fmt.Fprintln(stderr, "intake diff:", err)
		return ExitError
	}
	changes := differ.Diff(old, cur)
	fmt.Fprintf(stdout, "%d changes from %s\n", len(changes), termsafe.String(base))
	for _, c := range changes {
		line := c.Kind + " " + c.Item
		if c.Detail != "" {
			line += ": " + c.Detail
		}
		fmt.Fprintln(stdout, termsafe.String(line))
	}
	return ExitOK
}
