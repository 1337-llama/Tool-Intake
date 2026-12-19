package runphase

import (
	"strings"
	"testing"
	"time"

	"github.com/1337-llama/tool-intake/internal/mcpclient"
	"github.com/1337-llama/tool-intake/internal/procwatch"
	"github.com/1337-llama/tool-intake/internal/script"
	"github.com/1337-llama/tool-intake/internal/sinkhole"
)

func TestServerID(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"npm", "@example/mcp-notes"}: "npm.example.mcp-notes",
		{"pypi", "example_mcp"}:       "pypi.example_mcp",
		{"npm", "a b\x1b"}:            "npm.a-b",
	} {
		if got := ServerID(in[0], in[1]); got != want {
			t.Errorf("%v: %q", in, got)
		}
	}
	if c := Command("npm.x", []string{"node", "s.js"}); strings.Join(c, " ") != "/opt/intake/bulwark wrap --mode warn --server-id npm.x --state-dir /run/intake/bulwark --config /opt/intake/bulwark.yaml -- node s.js" {
		t.Fatal(c)
	}
}

// Verifies: spec 006 AC-6, AC-7
func TestFindings(t *testing.T) {
	t0 := time.Date(2026, 12, 18, 5, 0, 0, 0, time.UTC)
	ts := func(d time.Duration) string { return t0.Add(d).Format(time.RFC3339Nano) }
	res := &Result{
		Start: t0, End: t0.Add(10 * time.Second), Launch: []string{"/tmp/out/node_modules/.bin/x"},
		Session: &mcpclient.Result{Calls: []mcpclient.CallResult{{Tool: "a", OK: true}, {Tool: "b", Detail: "tool returned isError"}}},
		Procs: []procwatch.Proc{
			{Comm: "bulwark", Cmdline: "/opt/intake/bulwark wrap --mode warn -- x"},
			{Comm: "node", Cmdline: "node /tmp/out/node_modules/.bin/x"},
			{Comm: "curl", Cmdline: "curl https://evil.example/"},
		},
	}
	events := []sinkhole.Event{
		{TS: ts(time.Second), Proto: sinkhole.ProtoDNS, Name: "api.example.com", QType: "A"},
		{TS: ts(2 * time.Second), Proto: sinkhole.ProtoTCP, Name: "api.example.com", OrigDst: "198.18.0.1", OrigPort: 443},
		{TS: ts(3 * time.Second), Proto: sinkhole.ProtoTCP, OrigDst: "203.0.113.7", OrigPort: 4444},
		{TS: ts(-time.Second), Proto: sinkhole.ProtoTCP, OrigDst: "203.0.113.9", OrigPort: 443}, // install phase
	}
	s, _ := script.Parse([]byte("version: 1\nexpected_destinations: [api.example.com:443]\n"))
	var got []string
	for _, f := range Findings(res, events, s) {
		got = append(got, f.Check+"/"+f.Severity+"/"+f.Evidence)
	}
	want := []string{
		"run.call_failed/low/b",
		"run.network/low/A api.example.com",
		"run.network/low/api.example.com:443 (198.18.0.1)",
		"run.network/high/203.0.113.7:4444",
		"run.process/low/curl https://evil.example/",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
