package subject

import (
	"errors"
	"testing"
)

// Verifies: FR-001 (spec 002 AC-1 to AC-3)
func TestParse(t *testing.T) {
	ok := map[string]Request{
		"npm:@example/mcp-notes@1.4.2":      {NPM, "@example/mcp-notes", "1.4.2"},
		"npm:mcp-notes@1.0.0-rc.1+build.5":  {NPM, "mcp-notes", "1.0.0-rc.1+build.5"},
		"pypi:Example_MCP.Weather@0.3.1":    {PyPI, "Example_MCP.Weather", "0.3.1"},
		"pypi:example-mcp@1.0rc1":           {PyPI, "example-mcp", "1.0rc1"},
		"pypi:example-mcp@2!1.0.post2.dev3": {PyPI, "example-mcp", "2!1.0.post2.dev3"},
		"dir:./servers/notes":               {Dir, "./servers/notes", ""},
	}
	for in, want := range ok {
		got, err := Parse(in)
		if err != nil || got != want {
			t.Errorf("Parse(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	bad := []string{
		"npm:mcp-notes", "npm:mcp-notes@latest", "npm:mcp-notes@^1.2.0", "npm:mcp-notes@1.x", "npm:mcp-notes@1.2",
		"npm:mcp-notes@01.2.3", "npm:Mcp-Notes@1.0.0", "npm:../../etc@1.0.0", "npm:@example/../x@1.0.0", "npm:@x@1.0.0",
		"pypi:example@>=1.0", "pypi:example@1.0.*", "pypi:example@1.0+local", "pypi:-bad@1.0", "pypi:ex/ample@1.0",
		"gem:rails@7.0.0", "npm", "dir:", "npm:mcp notes@1.0.0",
	}
	for _, in := range bad {
		if _, err := Parse(in); !errors.Is(err, ErrUsage) {
			t.Errorf("Parse(%q) accepted or wrong error: %v", in, err)
		}
	}
}

func TestNormalizePyPI(t *testing.T) {
	if got := NormalizePyPI("Example_MCP..Weather"); got != "example-mcp-weather" {
		t.Errorf("got %q", got)
	}
}
