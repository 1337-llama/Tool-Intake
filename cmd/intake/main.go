// Command intake vets AI agent extensions before they are installed.
package main

import (
	"os"

	"github.com/1337-llama/tool-intake/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
