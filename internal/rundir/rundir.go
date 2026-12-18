// Package rundir is the layout of a run directory (DESIGN.md §6.3, spec 008):
// what `intake check` writes under --out, and what a catalog version
// directory holds once published (spec 010). The differ reads two of them.
package rundir

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/sinkhole"
	"github.com/1337-llama/tool-intake/internal/static"
)

// Files in a run directory.
const (
	Report       = "report.json"
	ReportMD     = "report.md"
	Manifest     = "run.json"
	Fingerprints = "fingerprints.json" // C5's `bulwark tools list --json`
	Observed     = "observed.json"     // C5's observation file
	Launch       = "launch.txt"
	NPMLock      = "package-lock.json"
	PipLock      = "requirements.lock"
	EvidenceDir  = "evidence"
	// Evidence, untrusted content.
	Static         = "evidence/static.json"
	Sinkhole       = "evidence/sinkhole.jsonl"
	Transcript     = "evidence/transcript.jsonl"
	InstallFSDiff  = "evidence/install-fs-diff.json"
	Processes      = "evidence/processes.jsonl"
	ProxyLog       = "evidence/prefetch-proxy.jsonl"
	C4Fingerprints = "evidence/c4-fingerprints.json"
	C4Observed     = "evidence/c4-observed.json"
)

// MaxFile caps any file read back from a run directory.
const MaxFile = 32 << 20

// Run is what the differ needs from a run directory.
type Run struct {
	Dir      string
	Report   *report.Report
	Observed []byte // may be empty when the run stopped early
	Lock     []byte
	LockName string
	Static   *static.Output // nil when absent
	Events   []sinkhole.Event
}

// Load reads a run directory. Only report.json is required.
func Load(dir string) (*Run, error) {
	r := &Run{Dir: dir}
	b, err := read(dir, Report)
	if err != nil {
		return nil, err
	}
	r.Report, err = report.Read(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, Report), err)
	}
	if r.Observed, err = optional(dir, Observed); err != nil {
		return nil, err
	}
	for _, n := range []string{NPMLock, PipLock} {
		b, err := optional(dir, n)
		if err != nil {
			return nil, err
		}
		if b != nil {
			r.Lock, r.LockName = b, n
			break
		}
	}
	sb, err := optional(dir, Static)
	if err != nil {
		return nil, err
	}
	if sb != nil {
		if r.Static, err = static.ParseOutput(sb); err != nil {
			return nil, fmt.Errorf("%s: %w", Static, err)
		}
	}
	eb, err := optional(dir, Sinkhole)
	if err != nil {
		return nil, err
	}
	if r.Events, err = ReadEvents(eb); err != nil {
		return nil, err
	}
	return r, nil
}

func read(dir, name string) ([]byte, error) {
	p := filepath.Join(dir, filepath.FromSlash(name))
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxFile+1))
	if err == nil && len(b) > MaxFile {
		err = fmt.Errorf("%s is larger than %d bytes", p, MaxFile)
	}
	return b, err
}

func optional(dir, name string) ([]byte, error) {
	b, err := read(dir, name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// WriteFile writes one file of a run directory, creating its parent.
func WriteFile(dir, name string, b []byte) error {
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o644)
}

// JSONLines encodes values one per line.
func JSONLines[T any](vs []T) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, v := range vs {
		enc.Encode(v)
	}
	return b.Bytes()
}

// ReadEvents decodes evidence/sinkhole.jsonl.
func ReadEvents(b []byte) ([]sinkhole.Event, error) {
	var out []sinkhole.Event
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 1<<20)
	for n := 1; sc.Scan(); n++ {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var e sinkhole.Event
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return nil, fmt.Errorf("%s line %d: %w", Sinkhole, n, err)
		}
		out = append(out, e)
	}
	return out, sc.Err()
}
