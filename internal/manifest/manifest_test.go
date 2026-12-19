package manifest

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Verifies: spec 001 AC-9
func TestNewRunID(t *testing.T) {
	now := time.Date(2026, 12, 18, 2, 0, 0, 0, time.FixedZone("X", 3600))
	id, err := NewRunID(now, bytes.NewReader([]byte{0x7c, 0x1e}))
	if err != nil {
		t.Fatal(err)
	}
	if id != "run_2026-12-18T01-00-00Z_7c1e" {
		t.Errorf("got %q", id)
	}
	id, err = NewRunID(time.Now(), nil)
	if err != nil || !RunIDPattern.MatchString(id) {
		t.Errorf("random id %q, %v", id, err)
	}
}

func TestWriteAtomicAndPhases(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run.json")
	m := &Manifest{RunID: "run_x", Images: map[string]string{"tools": "sha256:1"}}
	t0 := time.Unix(0, 0)
	p := m.Begin("fetch", t0)
	p.Finish(t0.Add(time.Second), "ok", "")
	if err := WriteAtomic(path, m); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	var back Manifest
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Phases) != 1 || back.Phases[0].Status != "ok" {
		t.Errorf("phases: %+v", back.Phases)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("temporary file left behind: %v", entries)
	}
}
