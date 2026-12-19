// Package cli is the intake command line (DESIGN.md §6.1).
package cli

import (
	"fmt"
	"io"
	"os"

	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/version"
)

// Exit codes, as in MCP Bulwark (DESIGN.md §6.1).
const (
	ExitOK    = 0
	ExitError = 1
	ExitUsage = 2
	ExitBlock = 3
)

const usage = `usage:
  intake check   <ecosystem>:<name>@<exact-version> [--catalog DIR] [--script FILE] [--out DIR] [--trusted-root FILE]
  intake check   dir:<path> [--script FILE] [--out DIR]
  intake diff    <run-dir> (--against <run-dir> | --catalog DIR)
  intake publish <run-dir> --catalog DIR
  intake export  <run-dir> --bulwark DIR
  intake render  <report.json>
  intake bench   [--corpus DIR] [--set tuning|held-out] [--repeat N] [--out DIR]
  intake gc
  intake version
`

// Command is one subcommand.
type Command func(args []string, stdin io.Reader, stdout, stderr io.Writer) int

// commands is filled by each command's file, so later specs add theirs.
var commands = map[string]Command{
	"version": cmdVersion,
	"render":  cmdRender,
}

// planned are documented commands whose spec hasn't landed yet.
var planned []string

// Run executes the command line and returns the exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	if c, ok := commands[args[0]]; ok {
		return c(args[1:], stdin, stdout, stderr)
	}
	for _, p := range planned {
		if p == args[0] {
			fmt.Fprintf(stderr, "intake %s: not implemented yet\n", p)
			return ExitError
		}
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, usage)
		return ExitOK
	}
	fmt.Fprintf(stderr, "intake: unknown command %q\n%s", args[0], usage)
	return ExitUsage
}

func cmdVersion(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	fmt.Fprintf(stdout, "intake %s\nbulwark %s\nbulwark-sha256 %s\nrule-table %d\ntools-image %s\n", version.Intake, version.Bulwark, version.BulwarkSHA256, version.RuleTable, version.ToolsImage)
	return ExitOK
}

func cmdRender(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	f, err := os.Open(args[0])
	if err != nil {
		fmt.Fprintf(stderr, "intake render: %v\n", err)
		return ExitError
	}
	defer f.Close()
	r, err := report.Read(f)
	if err != nil {
		fmt.Fprintf(stderr, "intake render: %v\n", err)
		return ExitError
	}
	if err := report.RenderMarkdown(stdout, r); err != nil {
		fmt.Fprintf(stderr, "intake render: %v\n", err)
		return ExitError
	}
	return ExitOK
}
