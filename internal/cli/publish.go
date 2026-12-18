package cli

import (
	"flag"
	"fmt"
	"io"

	"github.com/1337-llama/tool-intake/internal/bundle"
	"github.com/1337-llama/tool-intake/internal/termsafe"
)

func init() {
	commands["export"] = cmdExport
	commands["publish"] = cmdPublish
}

// parseOne parses flags that may come before or after one positional
// argument.
func parseOne(fs *flag.FlagSet, args []string) (string, bool) {
	var pos []string
	for rest := args; ; {
		if err := fs.Parse(rest); err != nil {
			return "", false
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if len(pos) != 1 {
		return "", false
	}
	return pos[0], true
}

// cmdExport writes the handoff bundle for a Bulwark host (spec 010).
func cmdExport(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intake export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dest := fs.String("bulwark", "", "directory to write the bundle to (new or empty)")
	run, ok := parseOne(fs, args)
	if !ok || *dest == "" {
		fmt.Fprintln(stderr, "usage: intake export <run-dir> --bulwark DIR")
		return ExitUsage
	}
	files, err := bundle.Export(run, *dest)
	if err != nil {
		fmt.Fprintln(stderr, "intake export:", err)
		return ExitError
	}
	fmt.Fprintf(stdout, "wrote %d files to %s\n", len(files), termsafe.String(*dest))
	fmt.Fprintln(stdout, "next: start the server under `bulwark wrap --mode enforce`, then `bulwark tools approve --all --fingerprints fingerprints.json` (DESIGN.md §6.3)")
	return ExitOK
}

// cmdPublish copies a run into a catalog working tree for a pull request.
// It never commits, pushes, or merges (FR-017).
func cmdPublish(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intake publish", flag.ContinueOnError)
	fs.SetOutput(stderr)
	catalog := fs.String("catalog", "", "catalog working tree")
	run, ok := parseOne(fs, args)
	if !ok || *catalog == "" {
		fmt.Fprintln(stderr, "usage: intake publish <run-dir> --catalog DIR")
		return ExitUsage
	}
	dest, err := bundle.Publish(run, *catalog)
	if err != nil {
		fmt.Fprintln(stderr, "intake publish:", err)
		return ExitError
	}
	fmt.Fprintf(stdout, "wrote %s\nOpen a pull request with it; Intake does not commit or push.\n", termsafe.String(dest))
	return ExitOK
}
