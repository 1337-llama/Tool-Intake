package bundle

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/rundir"
	"github.com/1337-llama/tool-intake/internal/script"
	"github.com/1337-llama/tool-intake/internal/sinkhole"
)

const observed = `{"tools":{
 "fetch_url":{"fingerprint":"a","snapshot":{"name":"fetch_url","inputSchema":{"type":"object","properties":{"url":{"type":"string"},"timeout":{"type":"number"}}}}},
 "read_file":{"fingerprint":"b","snapshot":{"name":"read_file","inputSchema":{"type":"object","properties":{"path":{"type":"string"},"encoding":{"type":"string"}}}}},
 "send_email":{"fingerprint":"c","snapshot":{"name":"send_email","inputSchema":{"type":"object","properties":{"to":{"type":"string"},"cc":{"type":"array"},"body":{"type":"string"},"callback":{"type":"string","format":"uri"}}}}},
 "weird: name\n- x":{"fingerprint":"d","snapshot":{"name":"weird","inputSchema":{"type":"object","properties":{"file\"path":{"type":"string"}}}}},
 "add":{"fingerprint":"e","snapshot":{"name":"add","inputSchema":{"type":"object","properties":{"a":{"type":"number"}}}}}}}`

// Verifies: spec 010 AC-2 (arg_roles suggestions)
func TestSuggestConfig(t *testing.T) {
	b, err := SuggestConfig("npm.example.mcp-notes", []byte(observed))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(b), "# SUGGESTION") {
		t.Fatalf("no suggestion header:\n%s", b)
	}
	var c struct {
		Version int `yaml:"version"`
		Servers map[string]struct {
			ArgRoles map[string]map[string]string `yaml:"arg_roles"`
		} `yaml:"servers"`
	}
	if err := yaml.Unmarshal(b, &c); err != nil {
		t.Fatalf("not YAML: %v\n%s", err, b)
	}
	got := c.Servers["npm.example.mcp-notes"].ArgRoles
	want := map[string]map[string]string{
		"fetch_url":        {"url": "egress_url"},
		"read_file":        {"path": "fs_path"},
		"send_email":       {"to": "recipient", "cc": "recipient", "callback": "egress_url"},
		"weird: name\n- x": {"file\"path": "fs_path"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for tool, roles := range want {
		for arg, role := range roles {
			if got[tool][arg] != role {
				t.Errorf("%s.%s = %q, want %q (%v)", tool, arg, got[tool][arg], role, got)
			}
		}
	}
}

// Verifies: spec 010 AC-3, T-08 (deny-only suggestions)
func TestSuggestDeny(t *testing.T) {
	s, _ := script.Parse([]byte("version: 1\nexpected_destinations: ['docs.example.com:443']\n"))
	ev := []sinkhole.Event{{Proto: "dns", Name: "api.example.com"}, {Proto: "tcp", Name: "api.example.com", OrigPort: 443},
		{Proto: "tcp", OrigDst: "203.0.113.9", OrigPort: 80}, {Proto: "dns", Name: "evil\"} allow {true"}}
	b := SuggestDeny("npm.example.mcp-notes", "run_2026-12-18T00-00-00Z_0000", ev, s)
	r := string(b)
	for _, want := range []string{"package bulwark.authz", `input.server.id == "npm.example.mcp-notes"`, `"api.example.com"`, `"docs.example.com"`, `"203.0.113.9"`, "deny contains"} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q in\n%s", want, r)
		}
	}
	if strings.Contains(r, "allow") || strings.Contains(r, "evil") {
		t.Errorf("suggestion grants or injects:\n%s", r)
	}
	if empty := string(SuggestDeny("npm.x", "run", nil, nil)); !strings.Contains(empty, "set()") {
		t.Errorf("no destinations must deny every egress URL:\n%s", empty)
	}
}

func writeRun(t *testing.T, dir, verdict string, withFP bool) {
	t.Helper()
	r := &report.Report{SchemaVersion: 1, RunID: "run_2026-12-18T00-00-00Z_0000", Verdict: verdict, Host: report.Host{Isolation: "guaranteed"},
		Subject: report.Subject{Ecosystem: "npm", Name: "@example/mcp-notes", Version: "1.4.2"}, ChecksRun: []string{}, ChecksSkipped: []report.Skipped{}, Limits: []string{}}
	b, _ := json.Marshal(r)
	files := map[string]string{rundir.Report: string(b), rundir.ReportMD: "# r", rundir.Launch: "x", rundir.NPMLock: "{}", BulwarkVersion: "0.2.0\n",
		SuggestedConfig: "# SUGGESTION", SuggestedDeny: "package bulwark.authz", rundir.Observed: "{}", rundir.Static: "{}", rundir.Manifest: "{}"}
	if withFP {
		files[rundir.Fingerprints] = `{"server_id":"npm.example.mcp-notes","items":[]}`
	}
	for n, c := range files {
		if err := rundir.WriteFile(dir, n, []byte(c)); err != nil {
			t.Fatal(err)
		}
	}
}

// Verifies: spec 010 AC-4 (export)
func TestExport(t *testing.T) {
	d := t.TempDir()
	run := filepath.Join(d, "run")
	writeRun(t, run, report.VerdictReview, true)
	out := filepath.Join(d, "out")
	files, err := Export(run, out)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 8 {
		t.Errorf("exported %v", files)
	}
	if _, err := os.Stat(filepath.Join(out, rundir.Static)); err == nil {
		t.Error("evidence exported into the Bulwark bundle")
	}
	if _, err := Export(run, out); err == nil {
		t.Error("non-empty destination accepted")
	}
	blocked := filepath.Join(d, "blocked")
	writeRun(t, blocked, report.VerdictBlock, true)
	if _, err := Export(blocked, filepath.Join(d, "o2")); err == nil || !strings.Contains(err.Error(), "block") {
		t.Errorf("block exported: %v", err)
	}
	nofp := filepath.Join(d, "nofp")
	writeRun(t, nofp, report.VerdictReview, false)
	if _, err := Export(nofp, filepath.Join(d, "o3")); err == nil {
		t.Error("run without recomputed fingerprints exported")
	}
	link := filepath.Join(d, "link")
	writeRun(t, link, report.VerdictReview, true)
	os.Remove(filepath.Join(link, rundir.Launch))
	os.Symlink("/etc/passwd", filepath.Join(link, rundir.Launch))
	if _, err := Export(link, filepath.Join(d, "o4")); err == nil {
		t.Error("symlink in the run directory followed")
	}
}

// Verifies: spec 010 AC-5, AC-6 (publish into the catalog layout, FR-017)
func TestPublish(t *testing.T) {
	d := t.TempDir()
	run := filepath.Join(d, "run")
	writeRun(t, run, report.VerdictNoFindings, true)
	cat := filepath.Join(d, "catalog")
	os.Mkdir(cat, 0o755)
	dest, err := Publish(run, cat)
	if err != nil {
		t.Fatal(err)
	}
	if dest != filepath.Join(cat, "npm", "@example", "mcp-notes", "1.4.2") {
		t.Fatalf("dest %s", dest)
	}
	for _, f := range []string{rundir.Report, rundir.Fingerprints, rundir.Observed, rundir.Static, SuggestedDeny} {
		if _, err := os.Stat(filepath.Join(dest, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	if _, err := os.Stat(filepath.Join(cat, ".git")); err == nil {
		t.Error("publish touched git")
	}
	if _, err := Publish(run, cat); err == nil {
		t.Error("existing version overwritten")
	}
	blocked := filepath.Join(d, "blocked")
	writeRun(t, blocked, report.VerdictBlock, true)
	if _, err := Publish(blocked, filepath.Join(d, "c2")); err == nil {
		t.Error("block published")
	}
}
