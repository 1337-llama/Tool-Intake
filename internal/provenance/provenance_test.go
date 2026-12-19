package provenance

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
)

func td(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// registry serves testdata at the npm and PyPI paths the checker uses.
func registry(t *testing.T, routes map[string][]byte) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := routes[r.URL.EscapedPath()]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func fileRoot(t *testing.T) func() (root.TrustedMaterial, error) {
	return FileRoot("testdata/trusted_root.json")
}

func pacote(t *testing.T, srv string, edit func(m map[string]any)) Input {
	var m map[string]any
	json.Unmarshal(td(t, "npm-pacote-22.0.2.json"), &m)
	dist := m["dist"].(map[string]any)
	if a, ok := dist["attestations"].(map[string]any); ok {
		a["url"] = srv + "/-/npm/v1/attestations/pacote@22.0.2"
	}
	if edit != nil {
		edit(m)
	}
	b, _ := json.Marshal(m)
	return Input{Ecosystem: "npm", Name: "pacote", Version: "22.0.2", Integrity: m["dist"].(map[string]any)["integrity"].(string), Metadata: b}
}

func checks(r *Result) string {
	var s []string
	for _, f := range r.Findings {
		s = append(s, f.Check+" "+f.Severity)
	}
	return strings.Join(s, ", ")
}

func npmServer(t *testing.T) *httptest.Server {
	return registry(t, map[string][]byte{
		"/-/npm/v1/keys":                       td(t, "npm-keys.json"),
		"/-/npm/v1/attestations/pacote@22.0.2": td(t, "npm-pacote-22.0.2.attestations.json"),
	})
}

// Verifies: spec 009 AC-1, AC-2, AC-4 with a real npm package (pacote 22.0.2)
func TestNPMVerified(t *testing.T) {
	srv := npmServer(t)
	r := Check(context.Background(), Config{NPMRegistry: srv.URL, TrustedRoot: fileRoot(t)}, pacote(t, srv.URL, nil))
	if r.Provenance.Status != Verified || len(r.Findings) != 0 {
		t.Fatalf("status %s findings %s skipped %v", r.Provenance.Status, checks(r), r.Skipped)
	}
	if !strings.HasPrefix(r.Provenance.SignedBy, "https://github.com/npm/pacote/.github/workflows/") || r.Provenance.Match == nil || !*r.Provenance.Match || r.SourceRef == "" {
		t.Fatalf("identity %+v ref %q", r.Provenance, r.SourceRef)
	}
	if strings.Join(r.Ran, ",") != "provenance.npm_signature,provenance.npm_attestation" {
		t.Fatalf("ran %v", r.Ran)
	}
}

// Verifies: spec 009 AC-3 (tampering and absence)
func TestNPMFailures(t *testing.T) {
	srv := npmServer(t)
	cfg := Config{NPMRegistry: srv.URL, TrustedRoot: fileRoot(t)}
	cases := map[string]struct {
		edit   func(m map[string]any)
		status string
		want   string
	}{
		"other tarball": {func(m map[string]any) {
			m["dist"].(map[string]any)["integrity"] = "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))
		}, Failed, "provenance.signature_invalid high, provenance.attestation_invalid high"},
		"bad signature": {func(m map[string]any) {
			for _, s := range m["dist"].(map[string]any)["signatures"].([]any) {
				s.(map[string]any)["sig"] = "MEUCIQC2m8gO5HF0dMVACW1hcgGNmqm/HNKUqJZFH2/o76ELJAIgKDY8+NXXL05ozAvqe1b3JVSfaHfrPYaEPsBW2dj9zZg=" // one byte changed below
				s.(map[string]any)["sig"] = strings.Replace(s.(map[string]any)["sig"].(string), "KDY8", "KDY9", 1)
			}
		}, Failed, "provenance.signature_invalid high"},
		"no attestation": {func(m map[string]any) { delete(m["dist"].(map[string]any), "attestations") }, None, "provenance.none medium"},
		"no signature": {func(m map[string]any) {
			delete(m["dist"].(map[string]any), "signatures")
			delete(m["dist"].(map[string]any), "attestations")
		}, None, "provenance.signature_absent medium, provenance.none medium"},
		"attestation elsewhere": {func(m map[string]any) {
			m["dist"].(map[string]any)["attestations"].(map[string]any)["url"] = "https://attacker.example/x"
		}, Failed, "provenance.attestation_invalid high"},
		"repository claim differs": {func(m map[string]any) {
			m["repository"] = map[string]any{"type": "git", "url": "git+https://github.com/example/not-pacote.git"}
		}, Verified, "provenance.repository_mismatch medium"},
	}
	for name, c := range cases {
		r := Check(context.Background(), cfg, pacote(t, srv.URL, c.edit))
		if r.Provenance.Status != c.status || checks(r) != c.want {
			t.Errorf("%s: status %s findings %q", name, r.Provenance.Status, checks(r))
		}
	}
	// Metadata for another package or version is refused outright.
	in := pacote(t, srv.URL, nil)
	in.Version = "22.0.1"
	if r := Check(context.Background(), cfg, in); r.Provenance.Status != Failed {
		t.Errorf("mismatched metadata: %s", r.Provenance.Status)
	}
}

// Verifies: spec 009 AC-6 (a missing trust root or network is not "none")
func TestUnavailable(t *testing.T) {
	srv := npmServer(t)
	cfg := Config{NPMRegistry: srv.URL, TrustedRoot: func() (root.TrustedMaterial, error) { return nil, errors.New("offline") }}
	r := Check(context.Background(), cfg, pacote(t, srv.URL, nil))
	if r.Provenance.Status != NotChecked || checks(r) != "provenance.unavailable medium" {
		t.Fatalf("status %s findings %q", r.Provenance.Status, checks(r))
	}
}

// Verifies: spec 009 AC-1 (expired keys are good for earlier publications)
func TestExpiredKey(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))
	h := sha256.Sum256([]byte("@example/mcp-notes@1.4.2:" + integrity))
	sig, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
	expires := time.Date(2025, 1, 29, 0, 0, 0, 0, time.UTC)
	keys, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"keyid": "SHA256:test", "key": base64.StdEncoding.EncodeToString(der), "expires": expires}}})
	meta, _ := json.Marshal(map[string]any{"name": "@example/mcp-notes", "version": "1.4.2", "dist": map[string]any{"integrity": integrity,
		"signatures": []any{map[string]any{"keyid": "SHA256:test", "sig": base64.StdEncoding.EncodeToString(sig)}}}})
	for _, c := range []struct {
		published time.Time
		want      string
	}{{expires.Add(-time.Hour), "pass"}, {expires.Add(time.Hour), "fail"}} {
		pack, _ := json.Marshal(map[string]any{"time": map[string]any{"1.4.2": c.published}})
		srv := registry(t, map[string][]byte{"/-/npm/v1/keys": keys, "/@example%2fmcp-notes": pack})
		var m npmMeta
		json.Unmarshal(meta, &m)
		cfg := Config{NPMRegistry: srv.URL}
		cfg.defaults()
		got, err := npmSignature(context.Background(), cfg, m)
		if err != nil || got != c.want {
			t.Errorf("published %v: %s %v", c.published, got, err)
		}
	}
}

func sampleproject(t *testing.T) Input {
	return Input{Ecosystem: "pypi", Name: "sampleproject", Version: "4.0.0", File: "sampleproject-4.0.0-py3-none-any.whl",
		Integrity: "sha256:c23e447ea90d796d1e645c35c4b2de125040add12a845825546f91c93f391b6b", Metadata: td(t, "pypi-sampleproject-4.0.0.json")}
}

const provPath = "/integrity/sampleproject/4.0.0/sampleproject-4.0.0-py3-none-any.whl/provenance"

// Verifies: spec 009 AC-5 with a real PEP 740 attestation (sampleproject 4.0.0)
func TestPyPIVerified(t *testing.T) {
	srv := registry(t, map[string][]byte{provPath: td(t, "pypi-sampleproject-4.0.0-py3-none-any.whl.provenance.json")})
	r := Check(context.Background(), Config{PyPIIndex: srv.URL, TrustedRoot: fileRoot(t)}, sampleproject(t))
	if r.Provenance.Status != Verified || len(r.Findings) != 0 {
		t.Fatalf("status %s findings %s skipped %v", r.Provenance.Status, checks(r), r.Skipped)
	}
	if !strings.Contains(r.Provenance.SignedBy, "github.com/pypa/sampleproject") || r.Provenance.Match == nil || !*r.Provenance.Match {
		t.Fatalf("identity %+v", r.Provenance)
	}
}

// Verifies: spec 009 AC-5 (failures)
func TestPyPIFailures(t *testing.T) {
	good := td(t, "pypi-sampleproject-4.0.0-py3-none-any.whl.provenance.json")
	otherPublisher := []byte(strings.Replace(string(good), `"repository":"pypa/sampleproject"`, `"repository":"example/sampleproject"`, 1))
	if string(otherPublisher) == string(good) {
		t.Fatal("fixture edit did not apply")
	}
	for name, c := range map[string]struct {
		body   []byte
		in     func(*Input)
		status string
		want   string
	}{
		"absent":          {nil, nil, None, "provenance.none medium"},
		"other file":      {good, func(in *Input) { in.Integrity = "sha256:" + strings.Repeat("00", 32) }, Failed, "provenance.attestation_invalid high"},
		"other publisher": {otherPublisher, nil, Failed, "provenance.attestation_invalid high"},
		"malformed":       {[]byte(`{"attestation_bundles":[]}`), nil, Failed, "provenance.attestation_invalid high"},
	} {
		routes := map[string][]byte{}
		if c.body != nil {
			routes[provPath] = c.body
		}
		srv := registry(t, routes)
		in := sampleproject(t)
		if c.in != nil {
			c.in(&in)
		}
		r := Check(context.Background(), Config{PyPIIndex: srv.URL, TrustedRoot: fileRoot(t)}, in)
		if r.Provenance.Status != c.status || checks(r) != c.want {
			t.Errorf("%s: status %s findings %q", name, r.Provenance.Status, checks(r))
		}
	}
}

func TestNormalizeRepo(t *testing.T) {
	for in, want := range map[string]string{
		"git+https://github.com/npm/pacote.git":   "github.com/npm/pacote",
		"https://GitHub.com/NPM/pacote/tree/main": "github.com/npm/pacote",
		"git@github.com:npm/pacote.git":           "github.com/npm/pacote",
		"github:npm/pacote":                       "github.com/npm/pacote",
		"git://github.com/npm/pacote":             "github.com/npm/pacote",
		"not a url":                               "",
		"https://example.com/":                    "",
	} {
		if got := NormalizeRepo(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestDir(t *testing.T) {
	if r := Check(context.Background(), Config{}, Input{Ecosystem: "dir"}); r.Provenance.Status != NotApplicable {
		t.Fatal(r.Provenance.Status)
	}
}
