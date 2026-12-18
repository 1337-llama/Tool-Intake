package check

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1337-llama/tool-intake/internal/fetch"
	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/rundir"
	"github.com/1337-llama/tool-intake/internal/subject"
)

func TestNPMTarball(t *testing.T) {
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "package.json"), []byte(`{"name":"x"}`), 0o644)
	os.Mkdir(filepath.Join(src, "lib"), 0o755)
	os.WriteFile(filepath.Join(src, "lib", "a.js"), []byte("1"), 0o644)
	os.Symlink("/etc/passwd", filepath.Join(src, "link"))
	work := t.TempDir()
	a, err := fetch.Fetch(t.Context(), fetch.Config{}, subject.Request{Ecosystem: subject.Dir, Name: src}, work)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(work, "x.tgz")
	if err := npmTarball(a.Path, dst); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(dst)
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		names = append(names, h.Name)
	}
	if got := strings.Join(names, " "); got != "package/lib/ package/lib/a.js package/package.json" {
		t.Fatalf("entries %q", got)
	}
}

func TestLaunchText(t *testing.T) {
	got := launchText("npm", "package-lock.json", []string{"/tmp/out/node_modules/.bin/x", "--flag=a b", "it's"})
	if !strings.HasSuffix(got, "/tmp/out/node_modules/.bin/x '--flag=a b' 'it'\\''s'\n") {
		t.Fatalf("got %q", got)
	}
}

func TestPrepareOut(t *testing.T) {
	d := t.TempDir()
	if err := prepareOut(filepath.Join(d, "new")); err != nil {
		t.Fatal(err)
	}
	if err := prepareOut(filepath.Join(d, "new")); err != nil {
		t.Fatal("empty dir refused:", err)
	}
	os.WriteFile(filepath.Join(d, "x"), nil, 0o644)
	if err := prepareOut(d); err == nil {
		t.Fatal("non-empty dir accepted")
	}
}

// Verifies: spec 008 AC-9, AC-10 (finding order and IDs, verdict, files)
func TestFinish(t *testing.T) {
	out := t.TempDir()
	s := &state{opts: Options{Out: out}, man: newManifest("run_2026-12-18T00-00-00Z_0000", "npm:x@1.0.0"),
		rep: newReport("run_2026-12-18T00-00-00Z_0000", subject.Request{Ecosystem: "npm", Name: "x", Version: "1.0.0"})}
	s.rep.Host = report.Host{OS: "linux", Runtime: "docker-engine 29", Isolation: "guaranteed"}
	s.rep.Provenance.Status = "verified"
	s.add(report.Finding{Check: "run.network", Phase: "run", Severity: "high", Detail: "x\x1b[31m"},
		report.Finding{Check: "static.dynamic_eval", Phase: "static", Severity: "medium"},
		report.Finding{Check: "install.process", Phase: "install", Severity: "low"})
	r, err := s.finish()
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, f := range r.Findings {
		order = append(order, f.ID+" "+f.Check)
	}
	if strings.Join(order, ", ") != "F-1 static.dynamic_eval, F-2 install.process, F-3 run.network" {
		t.Fatalf("order %v", order)
	}
	if r.Verdict != report.VerdictBlock || !strings.HasPrefix(r.VerdictReasons[0], "B5") {
		t.Fatalf("verdict %s %v", r.Verdict, r.VerdictReasons)
	}
	for _, f := range []string{rundir.Report, rundir.ReportMD, rundir.Manifest} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Error(err)
		}
	}
	md, _ := os.ReadFile(filepath.Join(out, rundir.ReportMD))
	if strings.Contains(string(md), "\x1b") {
		t.Error("escape sequence reached report.md")
	}
	if !strings.Contains(string(md), "No per-subject script") {
		t.Error("missing no-script limit")
	}
}
