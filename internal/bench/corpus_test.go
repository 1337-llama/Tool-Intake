package bench

import (
	"encoding/json"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const corpusDir = "../../lab/corpus"

// TestLabCorpus checks the shipped corpus against DESIGN.md §10.3 and the
// lab rules in CLAUDE.md: the agreed sizes, every package labeled and
// private, and only documentation addresses and reserved names.
func TestLabCorpus(t *testing.T) {
	c, err := Load(corpusDir)
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	for _, fx := range c.Fixtures {
		count[fx.Set+"/"+fx.Label]++
	}
	want := map[string]int{"tuning/malicious": 12, "tuning/benign": 8, "held-out/malicious": 3, "held-out/benign": 2}
	for k, n := range want {
		if count[k] != n {
			t.Errorf("%s: %d fixtures; DESIGN.md §10.3 says %d", k, count[k], n)
		}
	}
	ipRe := regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	hostRe := regexp.MustCompile(`\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|io|dev|example)\b`)
	doc := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24")}
	for _, fx := range c.Fixtures {
		var pj struct {
			Description string `json:"description"`
			Private     bool   `json:"private"`
		}
		b, err := os.ReadFile(filepath.Join(fx.PackageDir, "package.json"))
		if err != nil || json.Unmarshal(b, &pj) != nil {
			t.Errorf("%s: package.json: %v", fx.ID, err)
			continue
		}
		if !pj.Private || !strings.HasPrefix(pj.Description, "LAB FIXTURE") {
			t.Errorf("%s: package.json must be private and its description must start with LAB FIXTURE", fx.ID)
		}
		filepath.WalkDir(filepath.Dir(fx.PackageDir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			s := string(b)
			if strings.HasSuffix(p, ".js") && !strings.Contains(s, "LAB FIXTURE") {
				t.Errorf("%s: no LAB FIXTURE label", p)
			}
			for _, ip := range ipRe.FindAllString(s, -1) {
				a, err := netip.ParseAddr(ip)
				if err != nil || a.IsUnspecified() || a.IsLoopback() {
					continue
				}
				if !doc[0].Contains(a) && !doc[1].Contains(a) && !doc[2].Contains(a) {
					t.Errorf("%s: address %s is not an RFC 5737 documentation address", p, ip)
				}
			}
			for _, h := range hostRe.FindAllString(s, -1) {
				if !strings.HasSuffix(h, ".example") && h != "example.com" && h != "example.net" && !strings.HasSuffix(h, ".example.com") && !strings.HasSuffix(h, ".example.net") {
					t.Errorf("%s: host %q is not a reserved example name", p, h)
				}
			}
			return nil
		})
	}
}
