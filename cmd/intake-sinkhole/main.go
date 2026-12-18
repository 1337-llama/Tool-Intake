//go:build linux

// Command intake-sinkhole is the network sinkhole that runs in container C2
// (DESIGN.md §5.6, spec 004). It sets up the shared loopback-only namespace,
// drops privileges, and logs every DNS, TCP, and UDP attempt as JSON Lines on
// stdout until it receives SIGTERM. It forwards nothing.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/1337-llama/tool-intake/internal/sinkhole"
)

func main() {
	s := sinkhole.NewServer(os.Stdout, sinkhole.DefaultLimits)
	l, err := sinkhole.Setup()
	if err != nil {
		s.Error(err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	s.Ready("listening on udp/53, tcp/999, udp/998; uid 65534, no capabilities")
	s.Serve(ctx, l)
}
