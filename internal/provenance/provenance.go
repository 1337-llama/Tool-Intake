// Package provenance checks where a package came from without installing it
// (DESIGN.md §5.3, decision 18, FR-002, spec 009):
//
//   - npm registry signatures: ECDSA P-256 over "<name>@<version>:<integrity>",
//     with the keys from the registry's keys endpoint;
//   - npm provenance: the SLSA provenance Sigstore bundle from
//     dist.attestations.url, verified with sigstore-go against the public-good
//     trust root, its subject digest equal to the tarball's sha512;
//   - PyPI (PEP 740): each attestation from the Integrity API, converted to a
//     Sigstore bundle and verified the same way against the file's sha256,
//     with the certificate's source repository equal to the Trusted
//     Publisher's.
//
// The package's own repository metadata is attacker-controlled; the report
// shows it as "claims to be from" next to the signer, and whether they match.
package provenance

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/subject"
)

// Statuses (report.Provenance.Status).
const (
	Verified      = "verified"
	None          = "none"
	Failed        = "failed"
	NotApplicable = "not-applicable"
	NotChecked    = "not-checked"
)

// Config holds the endpoints and the trust root.
type Config struct {
	NPMRegistry string // default https://registry.npmjs.org
	PyPIIndex   string // default https://pypi.org
	Client      *http.Client
	MaxBody     int64 // default 8 MiB
	Timeout     time.Duration
	// TrustedRoot returns the Sigstore trust root; the default fetches the
	// public-good root through TUF (cached by sigstore-go).
	TrustedRoot func() (root.TrustedMaterial, error)
	Now         func() time.Time
}

func (c *Config) defaults() {
	if c.NPMRegistry == "" {
		c.NPMRegistry = "https://registry.npmjs.org"
	}
	if c.PyPIIndex == "" {
		c.PyPIIndex = "https://pypi.org"
	}
	if c.Client == nil {
		c.Client = &http.Client{}
	}
	if c.MaxBody == 0 {
		c.MaxBody = 8 << 20
	}
	if c.Timeout == 0 {
		c.Timeout = 30 * time.Second
	}
	if c.TrustedRoot == nil {
		c.TrustedRoot = PublicGoodRoot
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

var (
	pgOnce sync.Once
	pgRoot root.TrustedMaterial
	pgErr  error
)

// PublicGoodRoot fetches the Sigstore public-good trust root through TUF once.
func PublicGoodRoot() (root.TrustedMaterial, error) {
	pgOnce.Do(func() { pgRoot, pgErr = root.FetchTrustedRoot() })
	return pgRoot, pgErr
}

// FileRoot loads a trusted_root.json, for air-gapped or pinned use.
func FileRoot(path string) func() (root.TrustedMaterial, error) {
	return func() (root.TrustedMaterial, error) { return root.NewTrustedRootFromPath(path) }
}

// Input is what the fetcher learned about the subject.
type Input struct {
	Ecosystem string
	Name      string
	Version   string
	File      string
	Integrity string          // "sha512-<base64>" (npm) or "sha256:<hex>" (PyPI)
	Metadata  json.RawMessage // the registry's version metadata
}

// Result is the provenance section of the report plus its findings.
type Result struct {
	Provenance report.Provenance
	Ran        []string
	Skipped    []report.Skipped
	Findings   []report.Finding
	SourceRef  string // commit the build came from, when known
}

func (r *Result) add(check, sev, detail, evidence string) {
	r.Findings = append(r.Findings, report.Finding{Check: check, Severity: sev, Detail: detail, Evidence: evidence})
}

// unavailable records that a check couldn't be completed (network, trust
// root): the status stays not-checked and a medium finding asks for review.
func (r *Result) unavailable(id string, err error) {
	r.Skipped = append(r.Skipped, report.Skipped{ID: id, Reason: err.Error()})
	r.add("provenance.unavailable", report.SeverityMedium, "provenance could not be checked: "+err.Error(), "")
}

// Check runs the checks for the subject's ecosystem.
func Check(ctx context.Context, cfg Config, in Input) *Result {
	cfg.defaults()
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	switch in.Ecosystem {
	case subject.NPM:
		return checkNPM(ctx, cfg, in)
	case subject.PyPI:
		return checkPyPI(ctx, cfg, in)
	}
	r := &Result{Provenance: report.Provenance{Status: NotApplicable}}
	r.Skipped = append(r.Skipped, report.Skipped{ID: "provenance", Reason: "a local directory has no registry provenance"})
	return r
}

var errNotFound = errors.New("not found")

func get(ctx context.Context, cfg Config, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := cfg.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", u, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, cfg.MaxBody+1))
	if err == nil && int64(len(b)) > cfg.MaxBody {
		err = fmt.Errorf("GET %s: larger than %d bytes", u, cfg.MaxBody)
	}
	return b, err
}

// sameHost refuses URLs from metadata that point anywhere but the registry.
func sameHost(base, u string) error {
	b, err1 := url.Parse(base)
	p, err2 := url.Parse(u)
	if err1 != nil || err2 != nil || p.Scheme != "https" && p.Scheme != b.Scheme || !strings.EqualFold(p.Host, b.Host) {
		return fmt.Errorf("URL %q is not on the registry %s", u, base)
	}
	return nil
}

// NormalizeRepo reduces a repository URL to "host/owner/repo" for comparison.
func NormalizeRepo(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "git+")
	if rest, ok := strings.CutPrefix(s, "github:"); ok {
		s = "https://github.com/" + rest
	}
	if strings.HasPrefix(s, "git@") { // git@github.com:owner/repo.git
		s = "ssh://" + strings.Replace(strings.TrimPrefix(s, "git@"), ":", "/", 1)
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return ""
	}
	p := strings.Trim(u.Path, "/")
	p = strings.TrimSuffix(p, ".git")
	parts := strings.Split(p, "/")
	if len(parts) < 2 {
		return ""
	}
	return strings.ToLower(u.Hostname() + "/" + parts[0] + "/" + parts[1])
}

// verifyBundle verifies a Sigstore bundle over an artifact digest. Any
// signer is accepted here; the caller records and compares the identity.
func verifyBundle(tm root.TrustedMaterial, b *bundle.Bundle, alg string, digest []byte) (*verify.VerificationResult, error) {
	v, err := verify.NewVerifier(tm, verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1), verify.WithSignedCertificateTimestamps(1))
	if err != nil {
		return nil, err
	}
	return v.Verify(b, verify.NewPolicy(verify.WithArtifactDigest(alg, digest), verify.WithoutIdentitiesUnsafe()))
}

// --- npm ---

type npmMeta struct {
	Name       string          `json:"name"`
	Version    string          `json:"version"`
	Repository json.RawMessage `json:"repository"`
	Dist       struct {
		Integrity  string `json:"integrity"`
		Signatures []struct {
			KeyID string `json:"keyid"`
			Sig   string `json:"sig"`
		} `json:"signatures"`
		Attestations *struct {
			URL        string `json:"url"`
			Provenance struct {
				PredicateType string `json:"predicateType"`
			} `json:"provenance"`
		} `json:"attestations"`
	} `json:"dist"`
}

type npmKey struct {
	KeyID   string     `json:"keyid"`
	Key     string     `json:"key"`
	Expires *time.Time `json:"expires"`
}

func repoURL(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var o struct {
		URL string `json:"url"`
	}
	json.Unmarshal(raw, &o)
	return o.URL
}

func checkNPM(ctx context.Context, cfg Config, in Input) *Result {
	r := &Result{Provenance: report.Provenance{Status: NotChecked}}
	var m npmMeta
	if err := json.Unmarshal(in.Metadata, &m); err != nil || m.Name != in.Name || m.Version != in.Version || m.Dist.Integrity != in.Integrity {
		r.Provenance.Status = Failed
		r.add("provenance.metadata", report.SeverityHigh, "registry metadata does not match the fetched package", "")
		return r
	}
	r.Provenance.ClaimsRepo = repoURL(m.Repository)

	// Registry signature.
	sigStatus, err := npmSignature(ctx, cfg, m)
	switch {
	case err != nil:
		r.unavailable("provenance.npm_signature", err)
	case sigStatus == "absent":
		r.Ran = append(r.Ran, "provenance.npm_signature")
		r.add("provenance.signature_absent", report.SeverityMedium, "the registry has no signature for this version", "")
	case sigStatus == "fail":
		r.Ran = append(r.Ran, "provenance.npm_signature")
		r.Provenance.Status = Failed
		r.add("provenance.signature_invalid", report.SeverityHigh, "no registry signature verifies with the registry's keys", "")
	default:
		r.Ran = append(r.Ran, "provenance.npm_signature")
	}

	// Provenance attestation.
	if m.Dist.Attestations == nil || m.Dist.Attestations.URL == "" {
		r.Ran = append(r.Ran, "provenance.npm_attestation")
		if r.Provenance.Status != Failed {
			r.Provenance.Status = None
		}
		r.add("provenance.none", report.SeverityMedium, "this version was published without a provenance attestation", "")
		return r
	}
	alg, b64, _ := strings.Cut(m.Dist.Integrity, "-")
	digest, err := base64.StdEncoding.DecodeString(b64)
	if alg != "sha512" || err != nil || len(digest) != sha512.Size {
		r.Provenance.Status = Failed
		r.add("provenance.metadata", report.SeverityHigh, "dist.integrity is not a sha512 value", m.Dist.Integrity)
		return r
	}
	if err := sameHost(cfg.NPMRegistry, m.Dist.Attestations.URL); err != nil {
		r.Provenance.Status = Failed
		r.add("provenance.attestation_invalid", report.SeverityHigh, err.Error(), "")
		return r
	}
	body, err := get(ctx, cfg, m.Dist.Attestations.URL)
	if err != nil {
		r.unavailable("provenance.npm_attestation", fmt.Errorf("attestations: %w", err))
		return r
	}
	tm, err := cfg.TrustedRoot()
	if err != nil {
		r.unavailable("provenance.npm_attestation", fmt.Errorf("Sigstore trust root: %w", err))
		return r
	}
	r.Ran = append(r.Ran, "provenance.npm_attestation")
	res, err := npmAttestation(tm, body, digest)
	if err != nil {
		r.Provenance.Status = Failed
		r.add("provenance.attestation_invalid", report.SeverityHigh, "the provenance attestation does not verify: "+err.Error(), "")
		return r
	}
	if r.Provenance.Status != Failed {
		r.Provenance.Status = Verified
	}
	r.identity(res)
	return r
}

// npmSignature returns pass, fail, or absent.
func npmSignature(ctx context.Context, cfg Config, m npmMeta) (string, error) {
	if len(m.Dist.Signatures) == 0 {
		return "absent", nil
	}
	body, err := get(ctx, cfg, strings.TrimRight(cfg.NPMRegistry, "/")+"/-/npm/v1/keys")
	if err != nil {
		return "", fmt.Errorf("registry keys: %w", err)
	}
	var keys struct {
		Keys []npmKey `json:"keys"`
	}
	if err := json.Unmarshal(body, &keys); err != nil {
		return "", fmt.Errorf("registry keys: %w", err)
	}
	msg := sha256.Sum256([]byte(m.Name + "@" + m.Version + ":" + m.Dist.Integrity))
	var published *time.Time
	for _, s := range m.Dist.Signatures {
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		for _, k := range keys.Keys {
			if k.KeyID != s.KeyID {
				continue
			}
			der, err := base64.StdEncoding.DecodeString(k.Key)
			if err != nil {
				continue
			}
			pk, err := x509.ParsePKIXPublicKey(der)
			ec, ok := pk.(*ecdsa.PublicKey)
			if err != nil || !ok || !ecdsa.VerifyASN1(ec, msg[:], sig) {
				continue
			}
			if k.Expires == nil || k.Expires.After(cfg.Now()) {
				return "pass", nil
			}
			// An expired key is still good for versions published before
			// it expired.
			if published == nil {
				t, err := publishTime(ctx, cfg, m.Name, m.Version)
				if err != nil {
					return "", err
				}
				published = &t
			}
			if published.Before(*k.Expires) {
				return "pass", nil
			}
		}
	}
	return "fail", nil
}

func publishTime(ctx context.Context, cfg Config, name, version string) (time.Time, error) {
	body, err := get(ctx, cfg, strings.TrimRight(cfg.NPMRegistry, "/")+"/"+strings.Replace(name, "/", "%2f", 1))
	if err != nil {
		return time.Time{}, fmt.Errorf("publish time: %w", err)
	}
	var p struct {
		Time map[string]time.Time `json:"time"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return time.Time{}, fmt.Errorf("publish time: %w", err)
	}
	t, ok := p.Time[version]
	if !ok {
		return time.Time{}, fmt.Errorf("publish time of %s@%s missing", name, version)
	}
	return t, nil
}

var slsaTypes = map[string]bool{"https://slsa.dev/provenance/v1": true, "https://slsa.dev/provenance/v0.2": true}

// npmAttestation verifies the SLSA provenance bundle among the attestations.
func npmAttestation(tm root.TrustedMaterial, body, digest []byte) (*verify.VerificationResult, error) {
	var a struct {
		Attestations []struct {
			PredicateType string          `json:"predicateType"`
			Bundle        json.RawMessage `json:"bundle"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(body, &a); err != nil {
		return nil, err
	}
	for _, at := range a.Attestations {
		if !slsaTypes[at.PredicateType] {
			continue
		}
		var b bundle.Bundle
		if err := b.UnmarshalJSON(at.Bundle); err != nil {
			return nil, err
		}
		res, err := verifyBundle(tm, &b, "sha512", digest)
		if err != nil {
			return nil, err
		}
		if res.Statement == nil || !slsaTypes[res.Statement.PredicateType] {
			return nil, errors.New("the signed statement is not SLSA provenance")
		}
		return res, nil
	}
	return nil, errors.New("no SLSA provenance among the attestations")
}

// identity records who signed and whether it matches the package's claim.
func (r *Result) identity(res *verify.VerificationResult) {
	if res.Signature == nil || res.Signature.Certificate == nil {
		return
	}
	c := res.Signature.Certificate
	r.Provenance.SignedBy = c.BuildSignerURI
	if r.Provenance.SignedBy == "" {
		r.Provenance.SignedBy = c.SubjectAlternativeName
	}
	r.SourceRef = c.SourceRepositoryDigest
	if r.Provenance.ClaimsRepo != "" {
		match := NormalizeRepo(r.Provenance.ClaimsRepo) != "" && NormalizeRepo(r.Provenance.ClaimsRepo) == NormalizeRepo(c.SourceRepositoryURI)
		r.Provenance.Match = &match
		if !match {
			r.add("provenance.repository_mismatch", report.SeverityMedium,
				"the package says it comes from a different repository than the one that built it",
				"built from "+c.SourceRepositoryURI+"; claims "+r.Provenance.ClaimsRepo)
		}
	}
}

// --- PyPI (PEP 740) ---

type pepAttestation struct {
	Version              int `json:"version"`
	VerificationMaterial struct {
		Certificate         string            `json:"certificate"`
		TransparencyEntries []json.RawMessage `json:"transparency_entries"`
	} `json:"verification_material"`
	Envelope struct {
		Statement string `json:"statement"`
		Signature string `json:"signature"`
	} `json:"envelope"`
}

type pepProvenance struct {
	Version            int `json:"version"`
	AttestationBundles []struct {
		Publisher struct {
			Kind       string `json:"kind"`
			Repository string `json:"repository"`
			Project    string `json:"project"` // GitLab
			Workflow   string `json:"workflow"`
		} `json:"publisher"`
		Attestations []pepAttestation `json:"attestations"`
	} `json:"attestation_bundles"`
}

// ToBundle converts a PEP 740 attestation object to a Sigstore bundle
// (v0.3), as the pypi-attestations reference implementation does.
func ToBundle(a pepAttestation) (*bundle.Bundle, error) {
	if a.Version != 1 {
		return nil, fmt.Errorf("attestation version %d", a.Version)
	}
	entries := a.VerificationMaterial.TransparencyEntries
	if entries == nil {
		entries = []json.RawMessage{}
	}
	j, err := json.Marshal(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{
			"certificate": map[string]string{"rawBytes": a.VerificationMaterial.Certificate},
			"tlogEntries": entries,
		},
		"dsseEnvelope": map[string]any{
			"payload":     a.Envelope.Statement,
			"payloadType": "application/vnd.in-toto+json",
			"signatures":  []map[string]string{{"sig": a.Envelope.Signature}},
		},
	})
	if err != nil {
		return nil, err
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(j); err != nil {
		return nil, err
	}
	return &b, nil
}

type pypiInfo struct {
	Info struct {
		ProjectURLs map[string]string `json:"project_urls"`
		HomePage    string            `json:"home_page"`
	} `json:"info"`
}

// claimedRepo picks the source repository the project's metadata names.
func claimedRepo(meta json.RawMessage) string {
	var p pypiInfo
	json.Unmarshal(meta, &p)
	for _, k := range []string{"Source", "Source Code", "Repository", "Code", "source", "repository", "Homepage", "homepage"} {
		if v := p.Info.ProjectURLs[k]; NormalizeRepo(v) != "" {
			return v
		}
	}
	if NormalizeRepo(p.Info.HomePage) != "" {
		return p.Info.HomePage
	}
	return ""
}

var publisherHosts = map[string]string{"GitHub": "github.com", "GitLab": "gitlab.com"}

func checkPyPI(ctx context.Context, cfg Config, in Input) *Result {
	r := &Result{Provenance: report.Provenance{Status: NotChecked}}
	r.Provenance.ClaimsRepo = claimedRepo(in.Metadata)
	hexDigest, ok := strings.CutPrefix(in.Integrity, "sha256:")
	digest, err := hex.DecodeString(hexDigest)
	if !ok || err != nil || len(digest) != sha256.Size {
		r.Provenance.Status = Failed
		r.add("provenance.metadata", report.SeverityHigh, "the file digest is not a sha256 value", in.Integrity)
		return r
	}
	u := strings.TrimRight(cfg.PyPIIndex, "/") + "/integrity/" + url.PathEscape(in.Name) + "/" + url.PathEscape(in.Version) + "/" + url.PathEscape(in.File) + "/provenance"
	body, err := get(ctx, cfg, u)
	if errors.Is(err, errNotFound) {
		r.Ran = append(r.Ran, "provenance.pypi_attestation")
		r.Provenance.Status = None
		r.add("provenance.none", report.SeverityMedium, "this file was published without PEP 740 attestations", "")
		return r
	}
	if err != nil {
		r.unavailable("provenance.pypi_attestation", fmt.Errorf("integrity API: %w", err))
		return r
	}
	var p pepProvenance
	if err := json.Unmarshal(body, &p); err != nil || len(p.AttestationBundles) == 0 {
		r.Ran = append(r.Ran, "provenance.pypi_attestation")
		r.Provenance.Status = Failed
		r.add("provenance.attestation_invalid", report.SeverityHigh, "the provenance object is malformed", "")
		return r
	}
	tm, err := cfg.TrustedRoot()
	if err != nil {
		r.unavailable("provenance.pypi_attestation", fmt.Errorf("Sigstore trust root: %w", err))
		return r
	}
	r.Ran = append(r.Ran, "provenance.pypi_attestation")
	fail := func(detail string) *Result {
		r.Provenance.Status = Failed
		r.add("provenance.attestation_invalid", report.SeverityHigh, "a PEP 740 attestation does not verify: "+detail, "")
		return r
	}
	var last *verify.VerificationResult
	for _, ab := range p.AttestationBundles {
		host := publisherHosts[ab.Publisher.Kind]
		repo := ab.Publisher.Repository
		if repo == "" {
			repo = ab.Publisher.Project
		}
		for _, a := range ab.Attestations {
			b, err := ToBundle(a)
			if err != nil {
				return fail(err.Error())
			}
			res, err := verifyBundle(tm, b, "sha256", digest)
			if err != nil {
				return fail(err.Error())
			}
			if res.Statement == nil || !subjectNamed(res.Statement.Subject, in.File) {
				return fail("the statement's subject is not " + in.File)
			}
			c := res.Signature.Certificate
			if host != "" && NormalizeRepo(c.SourceRepositoryURI) != strings.ToLower(host+"/"+repo) {
				return fail(fmt.Sprintf("signed from %s, but the Trusted Publisher is %s/%s", c.SourceRepositoryURI, host, repo))
			}
			last = res
		}
	}
	if last == nil {
		return fail("no attestations")
	}
	r.Provenance.Status = Verified
	r.identity(last)
	return r
}

func subjectNamed[T interface{ GetName() string }](subjects []T, file string) bool {
	for _, s := range subjects {
		if s.GetName() == file {
			return true
		}
	}
	return false
}
