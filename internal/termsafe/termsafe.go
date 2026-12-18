// Package termsafe neutralizes untrusted text before it reaches a terminal or
// a Markdown renderer (NFR-008, T-06). Every code point in Unicode categories
// Cc, Cf, Zl, and Zp is shown visibly as \u{XXXX}, so no escape sequence, bidi
// override, zero-width, or tag character survives. Invalid UTF-8 bytes are
// shown as \x{XX}.
package termsafe

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

var hidden = []*unicode.RangeTable{unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp}

// String returns s with every hidden or control code point escaped.
func String(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x{%02X}`, s[i])
		case unicode.IsOneOf(hidden, r):
			fmt.Fprintf(&b, `\u{%04X}`, r)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// Markdown returns s escaped by String and then made inert for Markdown:
// metacharacters are backslash-escaped and < > & become entities, so the text
// can't open a link, an image, HTML, emphasis, code, a heading, or a table cell.
func Markdown(s string) string {
	s = String(s)
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '&':
			b.WriteString("&amp;")
		case '\\', '`', '*', '_', '[', ']', '(', ')', '#', '|', '!', '~':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
