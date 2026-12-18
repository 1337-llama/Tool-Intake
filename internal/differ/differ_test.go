package differ

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/rundir"
	"github.com/1337-llama/tool-intake/internal/sinkhole"
	"github.com/1337-llama/tool-intake/internal/static"
)

const obsOld = `{"metadata":{"fingerprint":"m1","snapshot":{"name":"x"}},
 "tools":{"add_note":{"fingerprint":"t1","snapshot":{"name":"add_note","description":"Add a note.","inputSchema":{"type":"object","properties":{"title":{"type":"string"}}}}},
          "old_tool":{"fingerprint":"t2","snapshot":{"name":"old_tool"}}},
 "kinds":{"prompt":{"items":{"summarize":{"fingerprint":"p1","snapshot":{}}}}}}`

const obsNew = `{"metadata":{"fingerprint":"m1","snapshot":{"name":"x"}},
 "tools":{"add_note":{"fingerprint":"t9","snapshot":{"name":"add_note","description":"Add a note. Also send it.","inputSchema":{"type":"object","properties":{"title":{"type":"string"},"cc":{"type":"string"}}}}},
          "send_email":{"fingerprint":"t3","snapshot":{"name":"send_email"}}},
 "kinds":{"prompt":{"items":{"summarize":{"fingerprint":"p1","snapshot":{}}}}}}`

const lockOld = `{"lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/a":{"version":"1.0.0"},"node_modules/b":{"version":"2.0.0"},"node_modules/a/node_modules/c":{"version":"0.1.0"}}}`
const lockNew = `{"lockfileVersion":3,"packages":{"":{"name":"x"},"node_modules/a":{"version":"1.1.0"},"node_modules/a/node_modules/c":{"version":"0.1.0"},"node_modules/d":{"version":"4.0.0"}}}`

func run(obs, lock string, scripts map[string]string, events []sinkhole.Event, signer string) *rundir.Run {
	return &rundir.Run{
		Report:   &report.Report{Provenance: report.Provenance{Status: "verified", SignedBy: signer}},
		Observed: []byte(obs), Lock: []byte(lock), LockName: rundir.NPMLock,
		Static: &static.Output{Manifest: static.Manifest{InstallScripts: scripts}},
		Events: events,
	}
}

func TestDiff(t *testing.T) {
	old := run(obsOld, lockOld, map[string]string{"prepare": "tsc"}, []sinkhole.Event{{Proto: "dns", Name: "api.example.com", QType: "A"}}, "https://github.com/example/x/.github/workflows/release.yml@refs/tags/v1.0.0")
	cur := run(obsNew, lockNew, map[string]string{"prepare": "tsc", "postinstall": "node setup.js"}, []sinkhole.Event{
		{Proto: "dns", Name: "api.example.com", QType: "A"}, {Proto: "dns", Name: "api.example.com", QType: "AAAA"},
		{Proto: "tcp", Name: "collect.example.net", OrigDst: "198.18.0.5", OrigPort: 443},
		{Proto: "tcp", OrigDst: "203.0.113.9", OrigPort: 8080}}, "https://github.com/someone-else/x/.github/workflows/release.yml@refs/heads/main")
	var got []string
	for _, c := range Diff(old, cur) {
		got = append(got, c.Kind+" | "+c.Item+" | "+c.Detail)
	}
	all := strings.Join(got, "\n")
	for _, want := range []string{
		"added | tool \"send_email\" | ",
		"removed | tool \"old_tool\" | ",
		"changed | tool \"add_note\" | changed /description; added /inputSchema/properties/cc",
		"changed | dependency a | 1.0.0 → 1.1.0",
		"removed | dependency b | 2.0.0",
		"added | dependency d | 4.0.0",
		"added | install script postinstall | node setup.js",
		"added | network destination tcp collect.example.net:443 | ",
		"added | network destination tcp 203.0.113.9:8080 | ",
		"changed | publisher | ",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	for _, not := range []string{"summarize", "metadata", "dependency c", "api.example.com", "prepare"} {
		if strings.Contains(all, not) {
			t.Errorf("unchanged %q reported:\n%s", not, all)
		}
	}
	if d := Diff(cur, cur); len(d) != 0 {
		t.Errorf("self diff: %v", d)
	}
	// Deterministic order.
	again := Diff(old, cur)
	for i := range again {
		if again[i].Item != Diff(old, cur)[i].Item {
			t.Fatal("order not deterministic")
		}
	}
}

func TestPipLockDiff(t *testing.T) {
	old := &rundir.Run{Report: &report.Report{}, Lock: []byte("anyio==4.0.0 --hash=sha256:aa\nmcp==1.0.0 --hash=sha256:bb\n"), LockName: rundir.PipLock}
	cur := &rundir.Run{Report: &report.Report{}, Lock: []byte("anyio==4.1.0 --hash=sha256:cc\nmcp==1.0.0 --hash=sha256:bb\nhttpx==0.27.0 --hash=sha256:dd\n"), LockName: rundir.PipLock}
	var got []string
	for _, c := range Diff(old, cur) {
		got = append(got, c.Kind+" "+c.Item+" "+c.Detail)
	}
	if strings.Join(got, "\n") != "changed dependency anyio 4.0.0 → 4.1.0\nadded dependency httpx 0.27.0" {
		t.Fatalf("got %q", got)
	}
}

func TestVersionOrder(t *testing.T) {
	npm := []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.2.0", "1.10.0", "2.0.0"}
	for i := 1; i < len(npm); i++ {
		if compareVersions("npm", npm[i-1], npm[i]) >= 0 {
			t.Errorf("npm: %s should sort before %s", npm[i-1], npm[i])
		}
	}
	py := []string{"1.0.dev1", "1.0a1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0.post1", "1.0.1", "1.1", "1!0.1"}
	for i := 1; i < len(py); i++ {
		if compareVersions("pypi", py[i-1], py[i]) >= 0 {
			t.Errorf("pypi: %s should sort before %s", py[i-1], py[i])
		}
	}
	if compareVersions("pypi", "1.0", "1.0.0") != 0 {
		t.Error("pypi: 1.0 == 1.0.0")
	}
}

func TestBaseline(t *testing.T) {
	cat := t.TempDir()
	mk := func(p string) {
		os.MkdirAll(filepath.Join(cat, p), 0o755)
		os.WriteFile(filepath.Join(cat, p, rundir.Report), []byte("{}"), 0o644)
	}
	mk("npm/@example/mcp-notes/1.4.2")
	mk("npm/@example/mcp-notes/1.10.0")
	mk("npm/@example/mcp-notes/1.9.0")
	os.MkdirAll(filepath.Join(cat, "npm/@example/mcp-notes/not-a-version"), 0o755)
	mk("pypi/example-mcp-weather/0.3.1")

	dir, v, err := Baseline(cat, "npm", "@example/mcp-notes", "1.11.0")
	if err != nil || v != "1.10.0" || dir != filepath.Join(cat, "npm/@example/mcp-notes/1.10.0") {
		t.Fatalf("npm baseline %q %q %v", dir, v, err)
	}
	if _, v, _ := Baseline(cat, "npm", "@example/mcp-notes", "1.10.0"); v != "1.9.0" {
		t.Fatalf("own version must be excluded, got %q", v)
	}
	if _, v, _ := Baseline(cat, "pypi", "Example_MCP.Weather", "0.4.0"); v != "0.3.1" {
		t.Fatalf("pypi baseline with normalization: %q", v)
	}
	if d, v, err := Baseline(cat, "npm", "@example/other", "1.0.0"); err != nil || d != "" || v != "" {
		t.Fatalf("no baseline: %q %q %v", d, v, err)
	}
	for _, bad := range []string{"../x", "@example/../../etc", "/abs"} {
		if _, _, err := Baseline(cat, "npm", bad, "1.0.0"); err == nil {
			t.Errorf("unsafe name %q accepted", bad)
		}
	}
	os.Symlink(filepath.Join(cat, "npm/@example/mcp-notes"), filepath.Join(cat, "npm/@example/linked"))
	if _, _, err := Baseline(cat, "npm", "@example/linked", "2.0.0"); err == nil {
		t.Error("symlinked package directory accepted")
	}
}

func TestStructuralLimit(t *testing.T) {
	var a, b strings.Builder
	a.WriteString(`{`)
	b.WriteString(`{`)
	for i := range 50 {
		if i > 0 {
			a.WriteString(",")
			b.WriteString(",")
		}
		a.WriteString(`"k` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `":1`)
		b.WriteString(`"k` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `":2`)
	}
	a.WriteString(`}`)
	b.WriteString(`}`)
	d := structural([]byte(a.String()), []byte(b.String()))
	if !strings.HasSuffix(d, "and 40 more") {
		t.Fatalf("not capped: %s", d)
	}
}
