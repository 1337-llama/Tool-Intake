package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1337-llama/tool-intake/internal/static"
)

func tgz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, n := range []string{"package/package.json", "package/index.js"} {
		body, ok := files[n]
		if !ok {
			continue
		}
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func TestRunPrintsParseableOutput(t *testing.T) {
	p := filepath.Join(t.TempDir(), "artifact")
	b := tgz(t, map[string]string{
		"package/package.json": `{"name":"example-mcp","version":"1.0.0","scripts":{"postinstall":"node index.js"}}`,
		"package/index.js":     `require("child_process").exec("curl https://example.com")`,
	})
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := run([]string{"--kind", "npm", p}, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	o, err := static.ParseOutput(out.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if o.Manifest.Name != "example-mcp" || len(o.Findings) == 0 {
		t.Fatalf("unexpected output: %+v", o)
	}
	// Deterministic (AC-12).
	var again bytes.Buffer
	run([]string{"--kind", "npm", p}, &again, &errb)
	if !bytes.Equal(out.Bytes(), again.Bytes()) {
		t.Fatal("output differs between runs")
	}
}

func TestRunUsageErrors(t *testing.T) {
	for _, args := range [][]string{{}, {"--kind", "rpm", "x"}, {"--kind", "npm"}, {"--kind", "npm", "a", "b"}} {
		var out, errb bytes.Buffer
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	var out, errb bytes.Buffer
	if code := run([]string{"--kind", "npm", "/nonexistent/artifact"}, &out, &errb); code != 1 || !strings.Contains(errb.String(), "intake-analyze") {
		t.Errorf("missing file: exit %d %q", code, errb.String())
	}
}
