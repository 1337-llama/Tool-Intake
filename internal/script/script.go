// Package script reads the per-subject script (DESIGN.md §6.5, spec 006):
// sample calls, the network destinations the subject is expected to try,
// and an optional launch command. It is reviewed with the catalog request.
package script

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/1337-llama/tool-intake/internal/mcpclient"
)

// Limits.
const (
	MaxBytes = 1 << 20
	MaxCalls = 50
)

// Script is version 1.
type Script struct {
	Version              int              `yaml:"version"`
	Launch               []string         `yaml:"launch"`
	Calls                []mcpclient.Call `yaml:"calls"`
	ExpectedDestinations []string         `yaml:"expected_destinations"`
}

var destRe = regexp.MustCompile(`^[A-Za-z0-9.-]+(?::[0-9]{1,5})?$`)

// Load reads and validates a script file.
func Load(path string) (*Script, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse validates a script: unknown keys, a wrong version, too many calls,
// or malformed destinations are refused.
func Parse(b []byte) (*Script, error) {
	if len(b) > MaxBytes {
		return nil, fmt.Errorf("script larger than %d bytes", MaxBytes)
	}
	var s Script
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("script: %w", err)
	}
	if s.Version != 1 {
		return nil, fmt.Errorf("script: version %d; want 1", s.Version)
	}
	if len(s.Calls) > MaxCalls {
		return nil, fmt.Errorf("script: %d calls; at most %d", len(s.Calls), MaxCalls)
	}
	for i, c := range s.Calls {
		if c.Tool == "" {
			return nil, fmt.Errorf("script: calls[%d] has no tool", i)
		}
	}
	for _, d := range s.ExpectedDestinations {
		if !destRe.MatchString(d) {
			return nil, fmt.Errorf("script: expected destination %q is not a host or host:port", d)
		}
	}
	for _, a := range s.Launch {
		if strings.ContainsAny(a, "\x00\n") {
			return nil, errors.New("script: launch arguments can't contain NUL or newlines")
		}
	}
	return &s, nil
}

// Expected reports whether a destination (name or IP, and port) is listed.
func (s *Script) Expected(host string, port int) bool {
	if s == nil {
		return false
	}
	for _, d := range s.ExpectedDestinations {
		h, p, hasPort := strings.Cut(d, ":")
		if strings.EqualFold(h, host) && (!hasPort || p == fmt.Sprint(port)) {
			return true
		}
	}
	return false
}

// Container paths of installed commands (spec 005).
const (
	NPMBinDir = "/tmp/out/node_modules/.bin/"
	PyBinDir  = "/tmp/venv/bin/"
)

// ErrNoLaunch means no launch command could be chosen.
var ErrNoLaunch = errors.New("no launch command: the package declares no command and the script has no launch")

// LaunchCommand picks the run command: the script's launch if given, else
// the package's own command (the one named after the package, or the only
// one, or the first by name).
func LaunchCommand(s *Script, ecosystem, pkg string, bins map[string]string) ([]string, error) {
	if s != nil && len(s.Launch) > 0 {
		return s.Launch, nil
	}
	if len(bins) == 0 {
		return nil, ErrNoLaunch
	}
	names := make([]string, 0, len(bins))
	for n := range bins {
		names = append(names, n)
	}
	sort.Strings(names)
	pick := names[0]
	base := pkg[strings.LastIndex(pkg, "/")+1:]
	if _, ok := bins[base]; ok {
		pick = base
	}
	if ecosystem == "pypi" {
		return []string{PyBinDir + pick}, nil
	}
	return []string{NPMBinDir + pick}, nil
}
