package hostinfo

import "testing"

// Verifies: FR-020 (spec 001 AC-8)
func TestIsolation(t *testing.T) {
	cases := []struct {
		goos, os string
		want     string
	}{
		{"linux", "Ubuntu 24.04 LTS", Guaranteed},
		{"linux", "Debian GNU/Linux 13", Guaranteed},
		{"linux", "Docker Desktop", NotGuaranteed},
		{"darwin", "Docker Desktop", NotGuaranteed},
		{"windows", "Docker Desktop", NotGuaranteed},
		{"darwin", "", NotGuaranteed},
		{"linux", "", NotGuaranteed}, // runtime unknown: never claim isolation
	}
	for _, c := range cases {
		if got := Isolation(c.goos, c.os); got != c.want {
			t.Errorf("Isolation(%q, %q) = %q, want %q", c.goos, c.os, got, c.want)
		}
	}
}
