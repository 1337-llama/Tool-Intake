// Package manifest is the run manifest, run.json (DESIGN.md §9, spec 001 AC-9).
package manifest

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// RunIDPattern matches run IDs (also in schemas/report.v1.json).
var RunIDPattern = regexp.MustCompile(`^run_[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}Z_[0-9a-f]{4}$`)

// NewRunID returns run_<UTC timestamp>_<4 hex>. rnd defaults to crypto/rand.
func NewRunID(now time.Time, rnd io.Reader) (string, error) {
	if rnd == nil {
		rnd = rand.Reader
	}
	var b [2]byte
	if _, err := io.ReadFull(rnd, b[:]); err != nil {
		return "", err
	}
	return "run_" + now.UTC().Format("2006-01-02T15-04-05Z") + "_" + hex.EncodeToString(b[:]), nil
}

// Phase is one step of a run with its timing and outcome.
type Phase struct {
	Name   string    `json:"name"`
	Start  time.Time `json:"start"`
	Ended  time.Time `json:"end,omitzero"`
	Status string    `json:"status"` // running | ok | failed | skipped | limit
	Detail string    `json:"detail,omitempty"`
}

// Manifest is run.json.
type Manifest struct {
	RunID            string            `json:"run_id"`
	Subject          string            `json:"subject"`
	IntakeVersion    string            `json:"intake_version"`
	BulwarkVersion   string            `json:"bulwark_version"`
	BulwarkSHA256    string            `json:"bulwark_sha256,omitempty"`
	RuleTableVersion int               `json:"rule_table_version"`
	Images           map[string]string `json:"images"`
	Isolation        string            `json:"isolation"`
	Phases           []*Phase          `json:"phases"`
	LimitsHit        []string          `json:"limits_hit"`
}

// Begin starts a phase and returns it; call Finish on it.
func (m *Manifest) Begin(name string, now time.Time) *Phase {
	p := &Phase{Name: name, Start: now.UTC(), Status: "running"}
	m.Phases = append(m.Phases, p)
	return p
}

// Finish records a phase's outcome.
func (p *Phase) Finish(now time.Time, status, detail string) {
	p.Ended, p.Status, p.Detail = now.UTC(), status, detail
}

// WriteAtomic writes v as indented JSON to path through a temporary file in
// the same directory and a rename, so readers never see a partial file.
func WriteAtomic(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}
