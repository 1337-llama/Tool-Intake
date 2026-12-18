package report

import (
	"bytes"
	"flag"
	"os"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

func renderFile(t *testing.T, name string) string {
	t.Helper()
	f, err := os.Open("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := Read(f)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := RenderMarkdown(&buf, r); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// Verifies: FR-010, FR-020, NFR-006, NFR-008 (spec 001 AC-5, AC-6, AC-7, AC-11): golden rendering.
func TestRenderGolden(t *testing.T) {
	got := renderFile(t, "block")
	golden := "testdata/block.md"
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("rendering differs from %s; run go test ./internal/report -update and review the diff", golden)
	}
}

func TestRenderProperties(t *testing.T) {
	got := renderFile(t, "block")
	lines := strings.Split(got, "\n")
	if !strings.HasPrefix(lines[0], "> **Isolation is not guaranteed on this host**") {
		t.Errorf("AC-7: first line is %q", lines[0])
	}
	for _, l := range StandardLimits {
		if !strings.Contains(got, l) {
			t.Errorf("AC-5: standard limit missing: %q", l)
		}
	}
	for _, bad := range []string{"\u202E", "<b>", "](https://", "\nnew line"} {
		if strings.Contains(got, bad) {
			t.Errorf("AC-6: untrusted text survived: %q", bad)
		}
	}
	// AC-6: each findings row stays one table row with exactly 7 pipes.
	for _, l := range lines {
		if strings.HasPrefix(l, "| F-") {
			if n := strings.Count(strings.ReplaceAll(l, `\|`, ""), "|"); n != 7 {
				t.Errorf("AC-6: row has %d cell separators: %q", n, l)
			}
		}
	}
	if strings.Contains(strings.ToLower(got), "safe") && !strings.Contains(got, "not a safety guarantee") {
		t.Error("AC-11: report says safe")
	}
}

func TestVerdictTextNeverSafe(t *testing.T) {
	for _, v := range []string{VerdictBlock, VerdictReview, VerdictNoFindings, "x"} {
		if strings.Contains(strings.ToLower(VerdictText(v)), "safe") {
			t.Errorf("AC-11: %q renders as %q", v, VerdictText(v))
		}
	}
}
