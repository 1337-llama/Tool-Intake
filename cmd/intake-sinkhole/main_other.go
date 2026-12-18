//go:build !linux

// Command intake-sinkhole runs only inside the Linux sandbox container.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "intake-sinkhole runs only on Linux, inside the intake-tools container")
	os.Exit(1)
}
