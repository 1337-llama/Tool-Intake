package cli

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/1337-llama/tool-intake/internal/engine"
	"github.com/1337-llama/tool-intake/internal/sandbox"
)

func init() { commands["gc"] = cmdGC }

// gcEngine is replaced in tests.
var gcEngine = func() (sandbox.Engine, error) {
	sock, err := engine.SocketFromEnv()
	if err != nil {
		return nil, err
	}
	return engine.New(sock), nil
}

// cmdGC removes containers and images left by crashed runs (spec 004 AC-7).
func cmdGC(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	eng, err := gcEngine()
	if err != nil {
		fmt.Fprintln(stderr, "intake gc:", err)
		return ExitError
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	n, err := sandbox.GC(ctx, eng)
	fmt.Fprintf(stdout, "removed %d containers and images labeled %s\n", n, sandbox.LabelRun)
	if err != nil {
		fmt.Fprintln(stderr, "intake gc:", err)
		return ExitError
	}
	return ExitOK
}
