// Package fetch downloads a subject's artifact from its registry and verifies
// the registry's integrity hash before anything parses it (FR-001, T-13,
// spec 002). It never unpacks or executes the artifact.
package fetch

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/1337-llama/tool-intake/internal/subject"
)

// Errors callers can branch on.
var (
	ErrIntegrity = errors.New("integrity check failed")
	ErrLimit     = errors.New("limit exceeded")
	ErrNotFound  = errors.New("not found in registry")
)

// Config says where to fetch from and how much to accept.
type Config struct {
	NPMRegistry  string   // default https://registry.npmjs.org
	PyPIIndex    string   // default https://pypi.org
	AllowedHosts []string // hosts artifacts may come from; default the official ones
	MaxArtifact  int64    // default 100 MiB
	MaxMetadata  int64    // default 8 MiB
	Timeout      time.Duration
	Client       *http.Client
	PythonTag    string // sandbox Python, e.g. "cp312"
}

func (c *Config) defaults() {
	if c.NPMRegistry == "" {
		c.NPMRegistry = "https://registry.npmjs.org"
	}
	if c.PyPIIndex == "" {
		c.PyPIIndex = "https://pypi.org"
	}
	if c.AllowedHosts == nil {
		c.AllowedHosts = []string{"registry.npmjs.org", "files.pythonhosted.org"}
	}
	if c.MaxArtifact == 0 {
		c.MaxArtifact = 100 << 20
	}
	if c.MaxMetadata == 0 {
		c.MaxMetadata = 8 << 20
	}
	if c.Timeout == 0 {
		c.Timeout = 60 * time.Second
	}
	if c.Client == nil {
		c.Client = &http.Client{}
	}
	if c.PythonTag == "" {
		c.PythonTag = "cp312"
	}
}

// Artifact is a downloaded, verified subject.
type Artifact struct {
	Request   subject.Request
	Path      string          // the verified file in the run directory
	File      string          // file name as published
	Integrity string          // "sha512-<base64>" (npm) or "sha256:<hex>" (pypi, dir)
	Metadata  json.RawMessage // raw registry metadata, for provenance (AC-9)
}

// Fetch resolves and downloads req into dir.
func Fetch(ctx context.Context, cfg Config, req subject.Request, dir string) (*Artifact, error) {
	cfg.defaults()
	ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
	defer cancel()
	switch req.Ecosystem {
	case subject.NPM:
		return fetchNPM(ctx, cfg, req, dir)
	case subject.PyPI:
		return fetchPyPI(ctx, cfg, req, dir)
	case subject.Dir:
		return packDir(cfg, req, dir)
	}
	return nil, fmt.Errorf("unknown ecosystem %q", req.Ecosystem)
}

func getJSON(ctx context.Context, cfg Config, u string, v any) (json.RawMessage, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Accept", "application/json")
	resp, err := cfg.Client.Do(r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%s: %w", u, ErrNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, cfg.MaxMetadata+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > cfg.MaxMetadata {
		return nil, fmt.Errorf("%s: metadata larger than %d bytes: %w", u, cfg.MaxMetadata, ErrLimit)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return nil, fmt.Errorf("%s: %w", u, err)
	}
	return b, nil
}

func (c Config) checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || u.User != nil || !slices.Contains(c.AllowedHosts, u.Host) {
		return fmt.Errorf("artifact URL %q is not HTTPS on an allowed host (T-13)", raw)
	}
	return nil
}

// download streams u into dir/file through h, refusing more than the cap, and
// renames into place only if the digest matches want.
func download(ctx context.Context, cfg Config, u, dir, file string, h hash.Hash, want []byte) (string, error) {
	if err := cfg.checkURL(u); err != nil {
		return "", err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := cfg.Client.Do(r)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	tmp, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, cfg.MaxArtifact+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if n > cfg.MaxArtifact {
		return "", fmt.Errorf("artifact larger than %d bytes: %w", cfg.MaxArtifact, ErrLimit)
	}
	if got := h.Sum(nil); !equal(got, want) {
		return "", fmt.Errorf("%s: %w", file, ErrIntegrity)
	}
	// The sandbox containers run as uid 65534 and get the artifact through
	// a read-only bind mount, so it must be world-readable (spec 009 found
	// this on the first registry run; CreateTemp makes 0600 files).
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return "", err
	}
	final := filepath.Join(dir, safeFileName(file))
	if err := os.Rename(tmp.Name(), final); err != nil {
		return "", err
	}
	return final, nil
}

func equal(a, b []byte) bool { return len(a) == len(b) && string(a) == string(b) }

// safeFileName keeps only the base name and refuses anything odd.
func safeFileName(f string) string {
	f = path.Base(strings.ReplaceAll(f, "\\", "/"))
	if f == "." || f == "/" || f == ".." || f == "" {
		return "artifact"
	}
	return f
}

// --- npm ---

type npmVersion struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Dist    struct {
		Tarball   string `json:"tarball"`
		Integrity string `json:"integrity"`
	} `json:"dist"`
}

func npmURL(registry, name, version string) string {
	return strings.TrimRight(registry, "/") + "/" + strings.Replace(name, "/", "%2f", 1) + "/" + url.PathEscape(version)
}

func fetchNPM(ctx context.Context, cfg Config, req subject.Request, dir string) (*Artifact, error) {
	var v npmVersion
	raw, err := getJSON(ctx, cfg, npmURL(cfg.NPMRegistry, req.Name, req.Version), &v)
	if err != nil {
		return nil, err
	}
	if v.Name != req.Name || v.Version != req.Version {
		return nil, fmt.Errorf("registry answered for %s@%s, not %s@%s (T-13)", v.Name, v.Version, req.Name, req.Version)
	}
	alg, b64, ok := strings.Cut(v.Dist.Integrity, "-")
	if !ok || alg != "sha512" {
		return nil, fmt.Errorf("dist.integrity %q is not a sha512 SRI value: %w", v.Dist.Integrity, ErrIntegrity)
	}
	want, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(want) != sha512.Size {
		return nil, fmt.Errorf("dist.integrity %q is malformed: %w", v.Dist.Integrity, ErrIntegrity)
	}
	file := path.Base(v.Dist.Tarball)
	p, err := download(ctx, cfg, v.Dist.Tarball, dir, file, sha512.New(), want)
	if err != nil {
		return nil, err
	}
	return &Artifact{Request: req, Path: p, File: safeFileName(file), Integrity: v.Dist.Integrity, Metadata: raw}, nil
}

// --- PyPI ---

type pypiFile struct {
	Filename    string            `json:"filename"`
	PackageType string            `json:"packagetype"`
	URL         string            `json:"url"`
	Digests     map[string]string `json:"digests"`
	Yanked      bool              `json:"yanked"`
}

type pypiRelease struct {
	Info struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"info"`
	URLs []pypiFile `json:"urls"`
}

// chooseFile implements spec 002 AC-5.
func chooseFile(files []pypiFile, pyTag string) (pypiFile, bool) {
	var manylinux, sdist *pypiFile
	for i := range files {
		f := &files[i]
		switch {
		case f.PackageType == "bdist_wheel" && strings.HasSuffix(f.Filename, "-none-any.whl") && (strings.Contains(f.Filename, "-py3-") || strings.Contains(f.Filename, ".py3-")):
			return *f, true
		case f.PackageType == "bdist_wheel" && strings.Contains(f.Filename, "-"+pyTag+"-") && strings.Contains(f.Filename, "manylinux") && strings.HasSuffix(f.Filename, "_x86_64.whl"):
			if manylinux == nil {
				manylinux = f
			}
		case f.PackageType == "sdist":
			if sdist == nil {
				sdist = f
			}
		}
	}
	if manylinux != nil {
		return *manylinux, true
	}
	if sdist != nil {
		return *sdist, true
	}
	return pypiFile{}, false
}

func fetchPyPI(ctx context.Context, cfg Config, req subject.Request, dir string) (*Artifact, error) {
	var rel pypiRelease
	u := strings.TrimRight(cfg.PyPIIndex, "/") + "/pypi/" + url.PathEscape(req.Name) + "/" + url.PathEscape(req.Version) + "/json"
	raw, err := getJSON(ctx, cfg, u, &rel)
	if err != nil {
		return nil, err
	}
	if subject.NormalizePyPI(rel.Info.Name) != subject.NormalizePyPI(req.Name) || rel.Info.Version != req.Version {
		return nil, fmt.Errorf("index answered for %s %s, not %s %s (T-13)", rel.Info.Name, rel.Info.Version, req.Name, req.Version)
	}
	f, ok := chooseFile(rel.URLs, cfg.PythonTag)
	if !ok {
		return nil, fmt.Errorf("%s %s has no usable wheel or sdist", req.Name, req.Version)
	}
	want, err := hex.DecodeString(f.Digests["sha256"])
	if err != nil || len(want) != sha256.Size {
		return nil, fmt.Errorf("%s: sha256 digest missing or malformed: %w", f.Filename, ErrIntegrity)
	}
	p, err := download(ctx, cfg, f.URL, dir, f.Filename, sha256.New(), want)
	if err != nil {
		return nil, err
	}
	return &Artifact{Request: req, Path: p, File: safeFileName(f.Filename), Integrity: "sha256:" + f.Digests["sha256"], Metadata: raw}, nil
}
