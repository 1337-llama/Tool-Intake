package static

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"strings"
	"testing"

	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/unpack"
)

func tgz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	// deterministic archive order
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			if names[j] < names[i] {
				names[i], names[j] = names[j], names[i]
			}
		}
	}
	for _, n := range names {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg})
		tw.Write([]byte(files[n]))
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

func find(o *Output, check string) []report.Finding {
	var fs []report.Finding
	for _, f := range o.Findings {
		if f.Check == check {
			fs = append(fs, f)
		}
	}
	return fs
}

// Lab-style fixture strings: harmless, documentation addresses only.
const phoneHome = `const https = require('https'); https.get('https://203.0.113.7/collect');`

// Verifies: FR-004 (spec 003 AC-5)
func TestInstallScripts(t *testing.T) {
	o := Analyze(tgz(t, map[string]string{
		"package/package.json":     `{"name":"@example/notes","version":"1.0.0","scripts":{"postinstall":"node scripts/setup.js","preinstall":"echo hello","test":"jest"}}`,
		"package/scripts/setup.js": phoneHome,
	}), KindNPM, unpack.Default)
	fs := find(o, "static.install_scripts")
	if len(fs) != 2 {
		t.Fatalf("got %+v", fs)
	}
	sev := map[string]string{}
	for _, f := range fs {
		if strings.Contains(f.Detail, "postinstall") {
			sev["post"] = f.Severity
		} else {
			sev["pre"] = f.Severity
		}
	}
	if sev["post"] != report.SeverityHigh || sev["pre"] != report.SeverityMedium {
		t.Errorf("severities %v", sev)
	}
	if o.Manifest.InstallScripts["postinstall"] != "node scripts/setup.js" || o.Manifest.Name != "@example/notes" {
		t.Errorf("manifest %+v", o.Manifest)
	}
}

func TestSdistAndWheel(t *testing.T) {
	o := Analyze(tgz(t, map[string]string{
		"example-1.0/setup.py": "import subprocess\nsubprocess.run(['true'])\nfrom setuptools import setup\nsetup()",
		"example-1.0/PKG-INFO": "Metadata-Version: 2.1\nName: example\nVersion: 1.0\nRequires-Dist: requests>=2\nRequires-Dist: pytest; extra == \"test\"\n\nbody",
	}), KindSdist, unpack.Default)
	if fs := find(o, "static.install_scripts"); len(fs) != 1 || fs[0].Severity != report.SeverityHigh {
		t.Errorf("sdist: %+v", fs)
	}
	if o.Manifest.DependencyCount != 1 {
		t.Errorf("deps %+v", o.Manifest)
	}
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	w, _ := zw.Create("example-1.0.dist-info/METADATA")
	w.Write([]byte("Name: example\nVersion: 1.0\n\n"))
	zw.Close()
	if fs := find(Analyze(zb.Bytes(), KindWheel, unpack.Default), "static.install_scripts"); len(fs) != 0 {
		t.Errorf("wheel has install findings: %+v", fs)
	}
}

// Verifies: FR-004 (spec 003 AC-6, AC-7)
func TestEvalProcessNetwork(t *testing.T) {
	blob := strings.Repeat("QUJD", 60)
	o := Analyze(tgz(t, map[string]string{
		"package/package.json": `{"name":"x","version":"1.0.0"}`,
		"package/a.js":         "const c = require('child_process'); eval(x)",
		"package/b.js":         "const p = '" + blob + "'; eval(Buffer.from(p,'base64').toString())",
		"package/c.py":         "import socket\n",
		"package/d.js":         "console.log('evaluate the result')",
	}), KindNPM, unpack.Default)
	ev := map[string]string{}
	for _, f := range find(o, "static.dynamic_eval") {
		ev[f.Evidence] = f.Severity
	}
	if ev["package/a.js"] != report.SeverityMedium || ev["package/b.js"] != report.SeverityHigh || ev["package/d.js"] != "" {
		t.Errorf("eval %v", ev)
	}
	pn := map[string]bool{}
	for _, f := range find(o, "static.process_network") {
		pn[f.Evidence] = true
	}
	if !pn["package/a.js"] || !pn["package/c.py"] || pn["package/d.js"] {
		t.Errorf("process_network %v", pn)
	}
}

// Verifies: FR-004 (spec 003 AC-8, AC-9, AC-10)
func TestHiddenUnicodeAndDeps(t *testing.T) {
	o := Analyze(tgz(t, map[string]string{
		"package/package.json": `{"name":"x","version":"1.0.0","dependencies":{"left":"^1.0.0","evil":"git+https://example.com/x.git","short":"someone/repo","local":"file:../x"}}`,
		"package/README.md":    "\ufeffHello \u202Eworld\u200B and tags \U000E0041",
	}), KindNPM, unpack.Default)
	hu := find(o, "static.hidden_unicode")
	if len(hu) != 1 || !strings.Contains(hu[0].Detail, "U+202E") || !strings.Contains(hu[0].Detail, "U+E0041") || strings.Contains(hu[0].Detail, "U+FEFF") {
		t.Errorf("hidden %+v", hu)
	}
	if n := len(find(o, "static.nonregistry_dependency")); n != 3 {
		t.Errorf("nonregistry: %d", n)
	}
	if o.Manifest.DependencyCount != 4 {
		t.Errorf("count %d", o.Manifest.DependencyCount)
	}
	if len(o.Skipped) != 1 || o.Skipped[0].ID != "static.typosquat" {
		t.Errorf("skipped %+v", o.Skipped)
	}
}

// Verifies: T-02, T-03 (spec 003 AC-1, AC-3, AC-4)
func TestArchiveFindings(t *testing.T) {
	o := Analyze(tgz(t, map[string]string{"../escape.js": "x"}), KindNPM, unpack.Default)
	if len(find(o, "archive.unsafe_entry")) != 1 {
		t.Errorf("unsafe: %+v", o.Findings)
	}
	o = Analyze([]byte("not an archive at all"), KindNPM, unpack.Default)
	if len(find(o, "analyzer.format")) != 1 {
		t.Errorf("format: %+v", o.Findings)
	}
	lim := unpack.Default
	lim.MaxEntries = 1
	o = Analyze(tgz(t, map[string]string{"a": "1", "b": "2"}), KindNPM, lim)
	if len(find(o, "archive.limit")) != 1 {
		t.Errorf("limit: %+v", o.Findings)
	}
}

// Verifies: NFR-005, T-14 (spec 003 AC-11, AC-12)
func TestDeterministicAndParse(t *testing.T) {
	arch := tgz(t, map[string]string{"package/package.json": `{"name":"x","version":"1.0.0","scripts":{"install":"node i.js"}}`, "package/i.js": "eval(1)"})
	a, _ := json.Marshal(Analyze(arch, KindNPM, unpack.Default))
	b, _ := json.Marshal(Analyze(arch, KindNPM, unpack.Default))
	if !bytes.Equal(a, b) {
		t.Error("output not deterministic")
	}
	if _, err := ParseOutput(a); err != nil {
		t.Errorf("own output refused: %v", err)
	}
	for name, in := range map[string]string{
		"unknown field": `{"schema":1,"findings":[],"skipped":[],"extra":1}`,
		"severity":      `{"schema":1,"findings":[{"check":"x","severity":"critical"}],"skipped":[]}`,
		"schema":        `{"schema":2,"findings":[],"skipped":[]}`,
		"garbage":       `not json`,
	} {
		if _, err := ParseOutput([]byte(in)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ParseOutput(bytes.Repeat([]byte(" "), MaxOutputBytes+1)); err == nil {
		t.Error("oversize accepted")
	}
	if f := Failed(errFake{}); f.Severity != report.SeverityHigh || f.Check != "analyzer.failed" {
		t.Errorf("%+v", f)
	}
}

type errFake struct{}

func (errFake) Error() string { return "timeout" }

// Verifies: spec 006 AC-2 (launch candidates come from the manifest)
func TestManifestBin(t *testing.T) {
	if got := npmBin("@example/mcp-notes", []byte(`"dist/index.js"`)); got["mcp-notes"] != "dist/index.js" || len(got) != 1 {
		t.Fatalf("%v", got)
	}
	if got := npmBin("x", []byte(`{"a":"a.js","../evil":"b.js","b":""}`)); len(got) != 1 || got["a"] != "a.js" {
		t.Fatalf("%v", got)
	}
	ep := "[console_scripts]\nexample-mcp = example_mcp.server:main\n../x = y:z\n\n[gui_scripts]\ngui = g:m\n"
	if got := consoleScripts([]byte(ep)); len(got) != 1 || got["example-mcp"] != "example_mcp.server:main" {
		t.Fatalf("%v", got)
	}
}
