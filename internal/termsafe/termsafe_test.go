package termsafe

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// Verifies: NFR-008 (spec 001 AC-6): every Cc, Cf, Zl, Zp code point is escaped; nothing else changes.
func TestStringEscapesEveryHiddenCodePoint(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if !utf8.ValidRune(r) {
			continue
		}
		in := "a" + string(r) + "b"
		out := String(in)
		if unicode.IsOneOf(hidden, r) {
			if strings.ContainsRune(out, r) || !strings.HasPrefix(out, `a\u{`) {
				t.Fatalf("U+%04X not escaped: %q", r, out)
			}
		} else if out != in {
			t.Fatalf("U+%04X changed: %q", r, out)
		}
	}
}

func TestStringInvalidUTF8(t *testing.T) {
	if got := String("a\xffb"); got != `a\x{FF}b` {
		t.Fatalf("got %q", got)
	}
}

// Verifies: NFR-008 (spec 001 AC-6): untrusted text can't add a line, cell, link, or HTML.
func TestMarkdown(t *testing.T) {
	cases := map[string]string{
		"plain":                    "plain",
		"a|b":                      `a\|b`,
		"[x](https://example.com)": `\[x\]\(https://example.com\)`,
		"<script>":                 `&lt;script&gt;`,
		"line1\nline2":             `line1\\u{000A}line2`, // the escape's own backslash is escaped, so Markdown shows \u{000A}
		"`code` *b* _i_ # h":       "\\`code\\` \\*b\\* \\_i\\_ \\# h",
		"\u202Egnp.exe":            `\\u{202E}gnp.exe`,
		"a\\b":                     `a\\b`,
		"!img":                     `\!img`,
	}
	for in, want := range cases {
		if got := Markdown(in); got != want {
			t.Errorf("Markdown(%q) = %q, want %q", in, got, want)
		}
	}
}
