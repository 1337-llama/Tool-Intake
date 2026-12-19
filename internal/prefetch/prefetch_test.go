package prefetch

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goodLock = `{"name":"intake-subject-host","lockfileVersion":3,"packages":{
 "":{"dependencies":{"example-mcp":"file:../../in/subject.tgz"}},
 "node_modules/example-mcp":{"version":"1.0.0","resolved":"file:../../in/subject.tgz"},
 "node_modules/is-number":{"version":"7.0.0","resolved":"https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz","integrity":"sha512-AAAA"},
 "node_modules/a/node_modules/b":{"version":"1.0.0","resolved":"https://registry.npmjs.org/b/-/b-1.0.0.tgz","integrity":"sha512-BBBB"}}}`

// Verifies: spec 005 AC-3 (T-10, T-22)
func TestCheckNPMLock(t *testing.T) {
	n, refused, err := CheckNPMLock([]byte(goodLock), "example-mcp")
	if err != nil || n != 2 || len(refused) != 0 {
		t.Fatalf("%d %v %v", n, refused, err)
	}
	bad := strings.NewReplacer(
		`https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz`, `git+ssh://git@github.com/example/is-number.git`,
		`"integrity":"sha512-BBBB"`, `"integrity":"sha1-BBBB"`,
	).Replace(goodLock)
	n, refused, err = CheckNPMLock([]byte(bad), "example-mcp")
	if err != nil || n != 2 || len(refused) != 2 || !strings.Contains(refused[0], "b (no sha512") || !strings.Contains(refused[1], "is-number (git+ssh") {
		t.Fatalf("%d %v %v", n, refused, err)
	}
	// Only the subject may be a file: dependency.
	other := strings.Replace(goodLock, `"node_modules/example-mcp"`, `"node_modules/someone-else"`, 1)
	if _, refused, _ := CheckNPMLock([]byte(other), "example-mcp"); len(refused) != 1 {
		t.Fatalf("file: dependency accepted: %v", refused)
	}
	if _, _, err := CheckNPMLock([]byte(`{"lockfileVersion":1}`), "x"); err == nil {
		t.Fatal("lockfile v1 accepted")
	}
}

func TestParseWheelName(t *testing.T) {
	for f, want := range map[string][2]string{
		"six-1.16.0-py2.py3-none-any.whl":                                                 {"six", "1.16.0"},
		"pydantic_core-2.27.1-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl": {"pydantic_core", "2.27.1"},
		"example_pkg-1.0-1-py3-none-any.whl":                                              {"example_pkg", "1.0"},
	} {
		n, v, ok := ParseWheelName(f)
		if !ok || n != want[0] || v != want[1] {
			t.Errorf("%s: %q %q %v", f, n, v, ok)
		}
	}
	for _, f := range []string{"x.whl", "../evil-1.0-py3-none-any.whl", "a-1.0.tar.gz"} {
		if _, _, ok := ParseWheelName(f); ok {
			t.Errorf("%s accepted", f)
		}
	}
}

// Verifies: spec 005 AC-4 (requirements can't smuggle pip options or URLs)
func TestPlanRefusals(t *testing.T) {
	ok := []string{"requests>=2.31", "pydantic (>=2,<3)", `typing-extensions; python_version < "3.11"`, "mcp[cli]==1.2.0", "anyio"}
	if _, _, err := plan(Request{Ecosystem: PyPI, File: "x-1.0.tar.gz", Sdist: true, Requires: ok}, Config{}); err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{
		"--index-url https://evil.example.com/simple",
		"-e git+https://github.com/example/x",
		"pkg @ https://evil.example.com/pkg.whl",
		"pkg @ file:///etc/passwd",
		"pkg\n--extra-index-url x",
	} {
		_, _, err := plan(Request{Ecosystem: PyPI, File: "x-1.0.tar.gz", Sdist: true, Requires: []string{r}}, Config{})
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%q: %v", r, err)
		}
	}
	for _, f := range []string{"../x.whl", "x y.whl", "x.exe", "$(id).whl"} {
		if _, _, err := plan(Request{Ecosystem: PyPI, File: f}, Config{}); err == nil {
			t.Errorf("file %q accepted", f)
		}
	}
	if _, env, _ := plan(Request{Ecosystem: NPM}, Config{ExtraCA: "/ca.pem"}); !strings.Contains(strings.Join(env, " "), "npm_config_ignore_scripts=true") || !strings.Contains(strings.Join(env, " "), "NODE_EXTRA_CA_CERTS") {
		t.Fatalf("npm env %v", env)
	}
}

func writeTar(t *testing.T, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for n, b := range files {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg})
		tw.Write([]byte(b))
	}
	tw.Close()
	p := filepath.Join(t.TempDir(), "deps.tar")
	os.WriteFile(p, buf.Bytes(), 0o600)
	return p
}

// Verifies: spec 005 AC-3, AC-4 (lockfiles from the dependency set)
func TestCheckDependencySet(t *testing.T) {
	r := &Result{DepsTar: writeTar(t, map[string]string{"out/package-lock.json": goodLock, "out/cache/_cacache/x": "blob"})}
	if err := r.check(Request{Ecosystem: NPM, Name: "example-mcp"}); err != nil || r.Count != 2 || r.LockName != NPMLock {
		t.Fatalf("npm: %+v %v", r, err)
	}
	r = &Result{DepsTar: writeTar(t, map[string]string{
		"out/wheels/example_mcp-1.0.0-py3-none-any.whl": "subject",
		"out/wheels/six-1.16.0-py2.py3-none-any.whl":    "dep",
	})}
	if err := r.check(Request{Ecosystem: PyPI, File: "example_mcp-1.0.0-py3-none-any.whl"}); err != nil {
		t.Fatal(err)
	}
	want := "example_mcp==1.0.0 --hash=sha256:" // sha256("subject")
	if r.Count != 1 || !strings.HasPrefix(string(r.Lock), want) || !strings.Contains(string(r.Lock), "six==1.16.0 --hash=sha256:") {
		t.Fatalf("pip lock %q count %d", r.Lock, r.Count)
	}
	r = &Result{DepsTar: writeTar(t, map[string]string{"out/other": "x"})}
	if err := r.check(Request{Ecosystem: NPM, Name: "x"}); err == nil {
		t.Fatal("missing lockfile accepted")
	}
	bad := strings.Replace(goodLock, "https://registry.npmjs.org/is-number", "https://evil.example.com/is-number", 1)
	r = &Result{DepsTar: writeTar(t, map[string]string{"out/package-lock.json": bad})}
	if err := r.check(Request{Ecosystem: NPM, Name: "example-mcp"}); !errors.Is(err, ErrRefused) || len(r.Refused) != 1 {
		t.Fatalf("other registry: %v %v", err, r.Refused)
	}
}
