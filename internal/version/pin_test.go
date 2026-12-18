package version

import (
	"os"
	"regexp"
	"testing"
)

// Verifies: spec 012 AC-2 (one Bulwark pin: the Makefile, the Action, and
// the binary agree)
func TestBulwarkPinsAgree(t *testing.T) {
	for _, f := range []string{"../../Makefile", "../../action.yml"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if m := regexp.MustCompile(`BULWARK_BINARY_SHA256\s*(?:\?=|:)\s*"?([0-9a-f]{64})`).FindSubmatch(b); m == nil || string(m[1]) != BulwarkSHA256 {
			t.Errorf("%s: BULWARK_BINARY_SHA256 %q; version.BulwarkSHA256 is %s", f, m, BulwarkSHA256)
		}
		if m := regexp.MustCompile(`BULWARK_VERSION\s*(?:\?=|:)\s*"?([0-9.]+)`).FindSubmatch(b); m == nil || string(m[1]) != Bulwark {
			t.Errorf("%s: BULWARK_VERSION %q; version.Bulwark is %s", f, m, Bulwark)
		}
	}
}
