// Command intake-analyze is the analyzer that runs inside container C1
// (spec 003). It reads one artifact, runs the static rules over it without
// writing any entry to disk, and prints one JSON document on stdout.
//
// Usage: intake-analyze --kind npm|pypi-wheel|pypi-sdist|dir ARTIFACT
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/1337-llama/tool-intake/internal/static"
	"github.com/1337-llama/tool-intake/internal/unpack"
)

// maxArtifact matches the fetcher's artifact cap (spec 002).
const maxArtifact = 100 << 20

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("intake-analyze", flag.ContinueOnError)
	fs.SetOutput(stderr)
	kind := fs.String("kind", "", "artifact kind: npm, pypi-wheel, pypi-sdist, or dir")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	switch *kind {
	case static.KindNPM, static.KindWheel, static.KindSdist, static.KindDir:
	default:
		fmt.Fprintln(stderr, "intake-analyze: --kind must be npm, pypi-wheel, pypi-sdist, or dir")
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "intake-analyze: exactly one artifact path is required")
		return 2
	}
	b, err := readCapped(fs.Arg(0), maxArtifact)
	if err != nil {
		fmt.Fprintln(stderr, "intake-analyze:", err)
		return 1
	}
	out := static.Analyze(b, *kind, unpack.Default)
	enc := json.NewEncoder(stdout)
	if err := enc.Encode(out); err != nil {
		fmt.Fprintln(stderr, "intake-analyze:", err)
		return 1
	}
	return 0
}

func readCapped(p string, max int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("artifact larger than the fetch cap")
	}
	return b, nil
}
