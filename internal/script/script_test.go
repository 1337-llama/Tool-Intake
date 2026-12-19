package script

import (
	"strings"
	"testing"
)

// Verifies: spec 006 AC-5
func TestParse(t *testing.T) {
	s, err := Parse([]byte(`version: 1
calls:
  - tool: add_note
    arguments: {title: "test", body: "hello from Example Corp"}
expected_destinations: [api.example.com:443, 203.0.113.5]
`))
	if err != nil || len(s.Calls) != 1 || s.Calls[0].Arguments["title"] != "test" {
		t.Fatalf("%+v %v", s, err)
	}
	if !s.Expected("api.example.com", 443) || s.Expected("api.example.com", 80) || !s.Expected("203.0.113.5", 8080) || s.Expected("evil.example", 443) {
		t.Fatal("Expected")
	}
	for name, bad := range map[string]string{
		"version":     "version: 2\n",
		"unknown key": "version: 1\nallow_egress: true\n",
		"no tool":     "version: 1\ncalls: [{arguments: {}}]\n",
		"bad dest":    "version: 1\nexpected_destinations: ['http://x/']\n",
		"too many":    "version: 1\ncalls:\n" + strings.Repeat("  - tool: a\n", MaxCalls+1),
		"not yaml":    "version: [\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Verifies: spec 006 AC-2
func TestLaunchCommand(t *testing.T) {
	bins := map[string]string{"zeta": "z.js", "mcp-notes": "n.js", "alpha": "a.js"}
	if got, _ := LaunchCommand(nil, "npm", "@example/mcp-notes", bins); got[0] != NPMBinDir+"mcp-notes" {
		t.Fatal(got)
	}
	if got, _ := LaunchCommand(nil, "npm", "other", bins); got[0] != NPMBinDir+"alpha" {
		t.Fatal(got)
	}
	if got, _ := LaunchCommand(nil, "pypi", "example-mcp", map[string]string{"example-mcp": "m:main"}); got[0] != PyBinDir+"example-mcp" {
		t.Fatal(got)
	}
	if got, _ := LaunchCommand(&Script{Launch: []string{"node", "/tmp/out/node_modules/x/server.js", "--stdio"}}, "npm", "x", nil); len(got) != 3 {
		t.Fatal(got)
	}
	if _, err := LaunchCommand(nil, "npm", "x", nil); err != ErrNoLaunch {
		t.Fatal(err)
	}
}
