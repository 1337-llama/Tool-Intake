package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/1337-llama/tool-intake/internal/bench"
	"github.com/1337-llama/tool-intake/internal/check"
	"github.com/1337-llama/tool-intake/internal/engine"
	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/script"
	"github.com/1337-llama/tool-intake/internal/subject"
)

func init() { commands["bench"] = cmdBench }

// cmdBench runs every corpus fixture through `intake check` (spec 011).
// Exit 1 when a fixture could not be run; the rates are reported either way.
func cmdBench(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intake bench", flag.ContinueOnError)
	fs.SetOutput(stderr)
	corpus := fs.String("corpus", filepath.Join("lab", "corpus"), "lab corpus directory (corpus.yaml)")
	set := fs.String("set", "", "only this set: tuning or held-out (default both)")
	repeat := fs.Int("repeat", 2, "runs per fixture (2 checks NFR-005 reproducibility)")
	out := fs.String("out", "", "result directory (default intake-bench/<run time>)")
	bulwark := fs.String("bulwark", defaultBulwark(), "pinned static linux/amd64 bulwark binary")
	tools := fs.String("tools-image", envOr("INTAKE_TOOLS_IMAGE", "intake-tools:dev"), "intake-tools image")
	extraCA := fs.String("extra-ca", os.Getenv("INTAKE_EXTRA_CA"), "CA bundle for the prefetch behind a TLS-intercepting proxy")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	if fs.NArg() != 0 || *repeat < 1 || *repeat > 5 {
		fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	var sets []string
	if *set != "" {
		sets = []string{*set}
	}
	c, err := bench.Load(*corpus)
	if err != nil {
		fmt.Fprintln(stderr, "intake bench:", err)
		return ExitError
	}
	if *out == "" {
		*out = filepath.Join("intake-bench", time.Now().UTC().Format("2006-01-02T15-04-05Z"))
	}
	if fi, err := os.Stat(*bulwark); err != nil || !fi.Mode().IsRegular() {
		fmt.Fprintf(stderr, "intake bench: Bulwark binary %q not found (build it with `make bulwark`, or pass --bulwark)\n", *bulwark)
		return ExitError
	}
	sock, err := engine.SocketFromEnv()
	if err != nil {
		fmt.Fprintln(stderr, "intake bench:", err)
		return ExitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	eng := engine.New(sock)
	runner := func(ctx context.Context, fx bench.Fixture, dir string) (*report.Report, error) {
		req, err := subject.Parse("dir:" + fx.PackageDir)
		if err != nil {
			return nil, err
		}
		var s *script.Script
		if fx.ScriptPath != "" {
			if s, err = script.Load(fx.ScriptPath); err != nil {
				return nil, err
			}
		}
		ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		return runCheck(ctx, check.Options{Request: req, Out: dir, Script: s, ToolsImage: *tools,
			Bulwark: *bulwark, ExtraCA: *extraCA, Engine: eng})
	}
	r, err := bench.Run(ctx, c, bench.Options{Out: *out, Sets: sets, Repeat: *repeat, Runner: runner, Log: stderr})
	if err != nil {
		fmt.Fprintln(stderr, "intake bench:", err)
		return ExitError
	}
	for _, s := range r.Sets {
		fmt.Fprintf(stdout, "%s: detection %d/%d (%.0f–%.0f %%), high-severity false positives %d/%d (%.0f–%.0f %%)\n", s.Set,
			s.Detection.Hits, s.Detection.N, 100*s.Detection.Low, 100*s.Detection.High, s.HighFP.Hits, s.HighFP.N, 100*s.HighFP.Low, 100*s.HighFP.High)
	}
	fmt.Fprintf(stdout, "run time: p95 %.1f s, max %.1f s (limit %.0f s)\n", r.Timing.P95, r.Timing.Max, r.Timing.Limit)
	if r.Reproducibility.N > 0 {
		fmt.Fprintf(stdout, "reproducible: %d/%d\n", r.Reproducibility.Same, r.Reproducibility.N)
	}
	fmt.Fprintf(stdout, "results: %s\n", filepath.Join(*out, bench.ResultMD))
	if r.Errors > 0 {
		var ids []string
		for _, o := range r.Fixtures {
			if o.Error != "" {
				ids = append(ids, o.ID)
			}
		}
		fmt.Fprintf(stderr, "intake bench: %d fixture(s) failed to run: %s\n", r.Errors, strings.Join(ids, ", "))
		return ExitError
	}
	return ExitOK
}
