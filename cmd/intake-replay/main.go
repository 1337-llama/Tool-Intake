// Command intake-replay is the stand-in MCP server that runs inside
// container C5 under `bulwark wrap` (spec 007). It answers the scripted
// client's requests from the transcript recorded in C4, so Bulwark
// recomputes its observation with no subject code present.
//
// Usage: intake-replay TRANSCRIPT
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/1337-llama/tool-intake/internal/replay"
)

// maxTranscript matches the scripted client's transcript cap.
const maxTranscript = 16 << 20

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: intake-replay TRANSCRIPT")
		return 2
	}
	f, err := os.Open(args[0])
	if err != nil {
		fmt.Fprintln(stderr, "intake-replay:", err)
		return 1
	}
	t, err := replay.Parse(f, maxTranscript)
	f.Close()
	if err != nil {
		fmt.Fprintln(stderr, "intake-replay:", err)
		return 1
	}
	if err := replay.Serve(t, stdin, stdout); err != nil {
		fmt.Fprintln(stderr, "intake-replay:", err)
		return 1
	}
	return 0
}
