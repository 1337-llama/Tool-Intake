package fetch

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/1337-llama/tool-intake/internal/subject"
)

var tarball = []byte("fake tarball bytes for @example/mcp-notes 1.4.2")

type fakeRegistry struct {
	srv       *httptest.Server
	integrity string
	name      string
	tarHost   string // override the tarball URL host
	body      []byte
	bigMeta   bool
}

func newFake(t *testing.T) *fakeRegistry {
	sum := sha512.Sum512(tarball)
	f := &fakeRegistry{integrity: "sha512-" + base64.StdEncoding.EncodeToString(sum[:]), name: "@example/mcp-notes", body: tarball}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.EscapedPath() == "/@example%2fmcp-notes/1.4.2":
			if f.bigMeta {
				w.Write([]byte(`{"pad":"` + strings.Repeat("x", 9<<20) + `"}`))
				return
			}
			host := f.srv.Listener.Addr().String()
			if f.tarHost != "" {
				host = f.tarHost
			}
			fmt.Fprintf(w, `{"name":%q,"version":"1.4.2","dist":{"tarball":"https://%s/@example/mcp-notes/-/mcp-notes-1.4.2.tgz","integrity":%q}}`, f.name, host, f.integrity)
		case strings.HasSuffix(r.URL.Path, "/mcp-notes-1.4.2.tgz"):
			w.Write(f.body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeRegistry) cfg() Config {
	return Config{NPMRegistry: f.srv.URL, AllowedHosts: []string{f.srv.Listener.Addr().String()}, Client: f.srv.Client(), Timeout: 5 * time.Second}
}

var notes = subject.Request{Ecosystem: subject.NPM, Name: "@example/mcp-notes", Version: "1.4.2"}

// Verifies: FR-001, T-13 (spec 002 AC-4, AC-6, AC-9)
func TestNPMHappyPath(t *testing.T) {
	f := newFake(t)
	dir := t.TempDir()
	a, err := Fetch(context.Background(), f.cfg(), notes, dir)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(a.Path)
	if string(b) != string(tarball) || a.File != "mcp-notes-1.4.2.tgz" || a.Integrity != f.integrity || len(a.Metadata) == 0 {
		t.Errorf("artifact %+v", a)
	}
	// The sandbox user (65534) reads it through a read-only bind mount.
	if fi, err := os.Stat(a.Path); err != nil || fi.Mode().Perm()&0o004 == 0 {
		t.Errorf("artifact not world-readable: %v %v", fi.Mode(), err)
	}
}

// Verifies: T-13 (spec 002 AC-6): a mismatch writes nothing.
func TestNPMIntegrityMismatch(t *testing.T) {
	f := newFake(t)
	f.body = []byte("tampered")
	dir := t.TempDir()
	if _, err := Fetch(context.Background(), f.cfg(), notes, dir); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("got %v", err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("files left: %v", entries)
	}
}

// Verifies: T-13 (spec 002 AC-4)
func TestNPMRefusals(t *testing.T) {
	cases := map[string]func(*fakeRegistry){
		"not HTTPS on an allowed host": func(f *fakeRegistry) { f.tarHost = "evil.example.com" },
		"not a sha512":                 func(f *fakeRegistry) { f.integrity = "sha1-AAAA" },
		"registry answered for":        func(f *fakeRegistry) { f.name = "@example/other" },
		"metadata larger":              func(f *fakeRegistry) { f.bigMeta = true },
	}
	for want, mutate := range cases {
		f := newFake(t)
		mutate(f)
		_, err := Fetch(context.Background(), f.cfg(), notes, t.TempDir())
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
	f := newFake(t)
	_, err := Fetch(context.Background(), f.cfg(), subject.Request{Ecosystem: subject.NPM, Name: "missing", Version: "1.0.0"}, t.TempDir())
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("404: %v", err)
	}
}

// Verifies: NFR-007 (spec 002 AC-7)
func TestNPMArtifactCap(t *testing.T) {
	f := newFake(t)
	cfg := f.cfg()
	cfg.MaxArtifact = 10
	if _, err := Fetch(context.Background(), cfg, notes, t.TempDir()); !errors.Is(err, ErrLimit) {
		t.Errorf("got %v", err)
	}
}

// Verifies: spec 002 AC-5
func TestChooseFile(t *testing.T) {
	w := func(n string) pypiFile { return pypiFile{Filename: n, PackageType: "bdist_wheel"} }
	sd := pypiFile{Filename: "ex-1.0.tar.gz", PackageType: "sdist"}
	cases := []struct {
		files []pypiFile
		want  string
	}{
		{[]pypiFile{sd, w("ex-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"), w("ex-1.0-py3-none-any.whl")}, "ex-1.0-py3-none-any.whl"},
		{[]pypiFile{sd, w("ex-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"), w("ex-1.0-cp312-cp312-win_amd64.whl")}, "ex-1.0-cp312-cp312-manylinux_2_17_x86_64.whl"},
		{[]pypiFile{w("ex-1.0-cp311-cp311-manylinux_2_17_x86_64.whl"), sd}, "ex-1.0.tar.gz"},
		{[]pypiFile{w("ex-1.0-py2-none-any.whl"), sd}, "ex-1.0.tar.gz"},
	}
	for _, c := range cases {
		got, ok := chooseFile(c.files, "cp312")
		if !ok || got.Filename != c.want {
			t.Errorf("got %q, want %q", got.Filename, c.want)
		}
	}
	if _, ok := chooseFile([]pypiFile{w("ex-1.0-cp39-win32.whl")}, "cp312"); ok {
		t.Error("chose an unusable file")
	}
}

// Verifies: FR-001, T-13 (spec 002 AC-5, AC-6)
func TestPyPI(t *testing.T) {
	wheel := []byte("fake wheel")
	sum := sha256.Sum256(wheel)
	digest := hex.EncodeToString(sum[:])
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pypi/Example_MCP/0.3.1/json":
			fmt.Fprintf(w, `{"info":{"name":"example-mcp","version":"0.3.1"},"urls":[{"filename":"example_mcp-0.3.1-py3-none-any.whl","packagetype":"bdist_wheel","url":"https://%s/f/example_mcp-0.3.1-py3-none-any.whl","digests":{"sha256":%q}}]}`, srv.Listener.Addr(), digest)
		case "/f/example_mcp-0.3.1-py3-none-any.whl":
			w.Write(wheel)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	cfg := Config{PyPIIndex: srv.URL, AllowedHosts: []string{srv.Listener.Addr().String()}, Client: srv.Client()}
	a, err := Fetch(context.Background(), cfg, subject.Request{Ecosystem: subject.PyPI, Name: "Example_MCP", Version: "0.3.1"}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if a.Integrity != "sha256:"+digest || a.File != "example_mcp-0.3.1-py3-none-any.whl" {
		t.Errorf("%+v", a)
	}
}

// Verifies: spec 002 AC-8
func TestPackDir(t *testing.T) {
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "package.json"), []byte(`{"name":"x"}`), 0o644)
	os.MkdirAll(filepath.Join(src, "lib"), 0o755)
	os.WriteFile(filepath.Join(src, "lib", "index.js"), []byte("module.exports = 1"), 0o755)
	os.Symlink("/etc/passwd", filepath.Join(src, "link"))
	req := subject.Request{Ecosystem: subject.Dir, Name: src}
	a1, err := Fetch(context.Background(), Config{}, req, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	os.Chtimes(filepath.Join(src, "package.json"), later, later)
	a2, err := Fetch(context.Background(), Config{}, req, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if a1.Integrity != a2.Integrity {
		t.Errorf("not deterministic: %s vs %s", a1.Integrity, a2.Integrity)
	}
	b, _ := os.ReadFile(a1.Path)
	if strings.Contains(string(b), "root:") {
		t.Error("symlink was followed")
	}
	if err := syscall.Mkfifo(filepath.Join(src, "fifo"), 0o644); err == nil {
		if _, err := Fetch(context.Background(), Config{}, req, t.TempDir()); err == nil || !strings.Contains(err.Error(), "unsupported file type") {
			t.Errorf("fifo: %v", err)
		}
	}
}

// TestLiveRegistries talks to the real registries; set INTAKE_NETWORK_TESTS=1.
func TestLiveRegistries(t *testing.T) {
	if os.Getenv("INTAKE_NETWORK_TESTS") != "1" {
		t.Skip("set INTAKE_NETWORK_TESTS=1 to fetch from registry.npmjs.org and pypi.org")
	}
	for _, s := range []string{"npm:@modelcontextprotocol/sdk@1.0.0", "pypi:pypi-attestations@0.0.27"} {
		req, err := subject.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		a, err := Fetch(context.Background(), Config{}, req, t.TempDir())
		if err != nil {
			t.Errorf("%s: %v", s, err)
			continue
		}
		u, _ := url.Parse("file://" + a.Path)
		t.Logf("%s -> %s %s", s, u.Path, a.Integrity)
	}
}
