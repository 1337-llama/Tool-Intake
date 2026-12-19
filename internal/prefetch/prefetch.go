// Package prefetch runs the dependency prefetch container C0 (DESIGN.md
// §5.4, decision 16, spec 005). The runtime image's own package manager
// resolves and downloads the subject's dependencies with every package
// script disabled. Its only network path is the allowlisting proxy in the
// Intake process (package proxy), reached through an internal Docker
// network. The result is a lockfile and an offline dependency set that the
// install phase (C3) installs from.
package prefetch

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/1337-llama/tool-intake/internal/proxy"
	"github.com/1337-llama/tool-intake/internal/sandbox"
)

// Ecosystems.
const (
	NPM  = "npm"
	PyPI = "pypi"
)

// Lockfile names inside the dependency set.
const (
	NPMLock = "package-lock.json"
	PipLock = "requirements.lock"
)

// Container paths shared with the install phase.
const (
	OutDir     = "/tmp/out"
	NPMSubject = "/in/subject.tgz"
	ExtraCAIn  = "/in/extra-ca.pem"
)

// Config holds the knobs of one prefetch.
type Config struct {
	Image   string        // runtime image (node or python)
	Timeout time.Duration // phase budget (§5.7: 45 s)
	MaxDeps int64         // bytes of the dependency set
	ExtraCA string        // optional host CA bundle for a TLS-intercepting proxy
	Proxy   proxy.Config
}

// DefaultConfig returns the §5.7 defaults for image.
func DefaultConfig(image string) Config {
	return Config{Image: image, Timeout: 45 * time.Second, MaxDeps: 1 << 30, Proxy: proxy.Defaults()}
}

// Request names the subject.
type Request struct {
	Ecosystem string
	Name      string   // npm package name, for the lockfile check
	File      string   // PyPI file name (wheel or sdist)
	Artifact  string   // host path of the verified artifact
	Sdist     bool     // PyPI source distribution
	Requires  []string // PyPI sdist: Requires-Dist from the analyzer manifest
}

// Result is what the install phase and the report need.
type Result struct {
	DepsTar  string          // host path: tar of OutDir, never extracted on the host
	LockName string          // NPMLock or PipLock
	Lock     []byte          // the lockfile
	Count    int             // dependencies, the subject excluded
	Refused  []string        // dependencies refused (git, URL, file, other registry)
	Proxy    []proxy.Request // every request C0 made
	Output   string          // C0's stderr tail, for a failed prefetch
}

// ErrRefused means a dependency can't be prefetched without running code
// or leaving the registries; the run stops before install (verdict review).
var ErrRefused = errors.New("dependency refused")

var (
	pypiFileRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*\.(whl|tar\.gz|zip)$`)
	// A PEP 508 requirement without a URL: name, extras, version specifiers,
	// and an environment marker. Lines with "@" or starting with "-" (pip
	// options) are refused, so a manifest can't add an index or a URL.
	requireRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?:\[[A-Za-z0-9._, -]+\])?\s*\(?\s*(?:(?:===|~=|==|!=|<=|>=|<|>)\s*[A-Za-z0-9.*+!_-]+\s*,?\s*)*\)?\s*(?:;[^@\n\r]*)?$`)
)

// Engine is what prefetch needs from the orchestrator.
type Engine = sandbox.Engine

// Run executes C0 and checks its output.
func Run(ctx context.Context, eng Engine, runID, runDir string, req Request, cfg Config) (*Result, error) {
	res := &Result{}
	script, env, err := plan(req, cfg)
	if err != nil {
		return res, err
	}
	netName := sandbox.RunNetworkPrefix + runID + "-prefetch"
	netID, err := eng.NetworkCreate(ctx, netName, true, map[string]string{sandbox.LabelRun: runID})
	if err != nil {
		return res, fmt.Errorf("prefetch network: %w", err)
	}
	defer eng.NetworkRemove(context.WithoutCancel(ctx), netID)
	gw, err := eng.NetworkGateway(ctx, netID)
	if err != nil {
		return res, err
	}
	// The proxy listens only on the run network's gateway address, so
	// nothing else on the host or the network can use it.
	ln, err := net.Listen("tcp4", net.JoinHostPort(gw, "0"))
	if err != nil {
		return res, fmt.Errorf("prefetch proxy: %w", err)
	}
	px := proxy.New(cfg.Proxy)
	pctx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { px.Serve(pctx, ln); close(done) }()
	defer func() { stop(); <-done; res.Proxy = px.Log() }()

	proxyURL := "http://" + ln.Addr().String()
	c := sandbox.Hardened(sandbox.RolePrefetch, runID, cfg.Image, []string{"sh", "-c", script}, netName)
	c.Env = append(c.Env, env...)
	c.Env = append(c.Env, "HTTPS_PROXY="+proxyURL, "https_proxy="+proxyURL, "HTTP_PROXY="+proxyURL, "http_proxy="+proxyURL, "NO_PROXY=", "no_proxy=")
	abs, err := filepath.Abs(req.Artifact)
	if err != nil {
		return res, err
	}
	c.HostConfig.Binds = []string{abs + ":" + artifactPath(req) + ":ro"}
	if cfg.ExtraCA != "" {
		ca, err := filepath.Abs(cfg.ExtraCA)
		if err != nil {
			return res, err
		}
		c.HostConfig.Binds = append(c.HostConfig.Binds, ca+":"+ExtraCAIn+":ro")
	}
	id, err := sandbox.Create(ctx, eng, c)
	if err != nil {
		return res, err
	}
	defer eng.Remove(context.WithoutCancel(ctx), id)
	if req.Ecosystem == PyPI && req.Sdist {
		reqs := append(append([]string(nil), req.Requires...), "setuptools", "wheel")
		t, err := TarFiles(map[string][]byte{"requirements.in": []byte(strings.Join(reqs, "\n") + "\n")})
		if err != nil {
			return res, err
		}
		if err := eng.CopyTo(ctx, id, "/tmp", bytes.NewReader(t)); err != nil {
			return res, err
		}
	}
	r, err := sandbox.Start(ctx, eng, id, cfg.Timeout, 64<<10)
	if err != nil {
		return res, err
	}
	res.Output = tail(r.Output.Stderr, 2000)
	switch {
	case r.TimedOut:
		return res, fmt.Errorf("prefetch timed out after %s", cfg.Timeout)
	case r.ExitCode != 0:
		return res, fmt.Errorf("prefetch failed (status %d); see the proxy log for refused hosts", r.ExitCode)
	}
	res.DepsTar = filepath.Join(runDir, "deps.tar")
	f, err := os.OpenFile(res.DepsTar, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return res, err
	}
	_, cerr := eng.CopyFrom(ctx, id, OutDir, f, cfg.MaxDeps)
	if err := f.Close(); cerr == nil {
		cerr = err
	}
	if cerr != nil {
		return res, cerr
	}
	if err := res.check(req); err != nil {
		return res, err
	}
	return res, nil
}

func artifactPath(req Request) string {
	if req.Ecosystem == NPM {
		return NPMSubject
	}
	return "/in/" + req.File
}

// plan returns the C0 script and extra environment. The script never
// interpolates untrusted text: the only variable part is a validated file
// name, and PyPI requirements travel in a file.
func plan(req Request, cfg Config) (string, []string, error) {
	switch req.Ecosystem {
	case NPM:
		env := []string{
			"npm_config_registry=https://registry.npmjs.org/",
			"npm_config_update_notifier=false",
			"npm_config_fund=false",
			"npm_config_audit=false",
			"npm_config_ignore_scripts=true",
			"npm_config_cache=" + OutDir + "/cache",
		}
		if cfg.ExtraCA != "" {
			env = append(env, "NODE_EXTRA_CA_CERTS="+ExtraCAIn)
		}
		return npmScript, env, nil
	case PyPI:
		if !pypiFileRe.MatchString(req.File) || strings.Contains(req.File, "..") {
			return "", nil, fmt.Errorf("unexpected PyPI file name %q", req.File)
		}
		for _, r := range req.Requires {
			if !requireRe.MatchString(strings.TrimSpace(r)) {
				return "", nil, fmt.Errorf("%w: requirement %q is not a plain registry requirement", ErrRefused, r)
			}
		}
		env := []string{
			"PIP_INDEX_URL=https://pypi.org/simple",
			"PIP_DISABLE_PIP_VERSION_CHECK=1",
			"PIP_NO_INPUT=1",
			"PIP_NO_CACHE_DIR=1",
			"PIP_ONLY_BINARY=:all:",
			"SUBJECT=/in/" + req.File,
		}
		if cfg.ExtraCA != "" {
			env = append(env, "PIP_CERT="+ExtraCAIn)
		}
		if req.Sdist {
			return pipSdistScript, env, nil
		}
		return pipWheelScript, env, nil
	}
	return "", nil, fmt.Errorf("prefetch: unknown ecosystem %q", req.Ecosystem)
}

// npmScript resolves the lockfile with scripts off, then fills the cache
// from a scratch copy so the output holds only the lockfile and the cache.
const npmScript = `set -eu
mkdir -p /tmp/out /tmp/fill
cd /tmp/out
printf '{"name":"intake-subject-host","version":"0.0.0","private":true}\n' > package.json
npm install --package-lock-only --ignore-scripts --no-audit --no-fund /in/subject.tgz
cp package.json package-lock.json /tmp/fill/
cd /tmp/fill
npm ci --ignore-scripts --no-audit --no-fund
`

// pipWheelScript downloads the subject wheel's dependency closure, wheels only.
const pipWheelScript = `set -eu
mkdir -p /tmp/out/wheels
pip download --only-binary=:all: --dest /tmp/out/wheels "$SUBJECT"
`

// pipSdistScript downloads the sdist's declared requirements and the build
// backend, wheels only. The sdist itself is built in the install phase,
// where running its code is expected and observed.
const pipSdistScript = `set -eu
mkdir -p /tmp/out/wheels
pip download --only-binary=:all: --dest /tmp/out/wheels -r /tmp/requirements.in
`

func tail(b []byte, n int) string {
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return string(b)
}

// check reads the dependency set without extracting it and builds or
// verifies the lockfile.
func (r *Result) check(req Request) error {
	f, err := os.Open(r.DepsTar)
	if err != nil {
		return err
	}
	defer f.Close()
	tr := tar.NewReader(f)
	type wheel struct{ name, version, sum string }
	var wheels []wheel
	for n := 0; ; n++ {
		if n > 200000 {
			return errors.New("dependency set has too many entries")
		}
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("dependency set: %w", err)
		}
		name := path.Clean(h.Name)
		switch {
		case req.Ecosystem == NPM && name == "out/"+NPMLock:
			if h.Size > 32<<20 {
				return errors.New("package-lock.json larger than 32 MiB")
			}
			if r.Lock, err = io.ReadAll(io.LimitReader(tr, 32<<20)); err != nil {
				return err
			}
		case req.Ecosystem == PyPI && path.Dir(name) == "out/wheels" && strings.HasSuffix(name, ".whl") && h.Typeflag == tar.TypeReg:
			wn, wv, ok := ParseWheelName(path.Base(name))
			if !ok {
				return fmt.Errorf("unexpected wheel file name %q", path.Base(name))
			}
			hs := sha256.New()
			if _, err := io.Copy(hs, tr); err != nil {
				return err
			}
			wheels = append(wheels, wheel{wn, wv, hex.EncodeToString(hs.Sum(nil))})
		}
	}
	switch req.Ecosystem {
	case NPM:
		if r.Lock == nil {
			return errors.New("prefetch produced no package-lock.json")
		}
		r.LockName = NPMLock
		var err error
		r.Count, r.Refused, err = CheckNPMLock(r.Lock, req.Name)
		if err != nil {
			return err
		}
	case PyPI:
		r.LockName = PipLock
		sort.Slice(wheels, func(i, j int) bool { return wheels[i].name < wheels[j].name })
		var b strings.Builder
		subject := NormalizeName(strings.SplitN(req.File, "-", 2)[0])
		for _, w := range wheels {
			fmt.Fprintf(&b, "%s==%s --hash=sha256:%s\n", w.name, w.version, w.sum)
			if NormalizeName(w.name) != subject {
				r.Count++
			}
		}
		r.Lock = []byte(b.String())
	}
	if len(r.Refused) > 0 {
		return fmt.Errorf("%w: %s", ErrRefused, strings.Join(r.Refused, ", "))
	}
	return nil
}

// CheckNPMLock counts dependencies and lists those that don't come from
// the official registry with a sha512 integrity (T-10, T-22). The subject
// itself is the one "file:" entry allowed.
func CheckNPMLock(b []byte, subject string) (int, []string, error) {
	var lock struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Resolved  string `json:"resolved"`
			Integrity string `json:"integrity"`
			Link      bool   `json:"link"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return 0, nil, fmt.Errorf("package-lock.json: %w", err)
	}
	if lock.LockfileVersion < 2 {
		return 0, nil, fmt.Errorf("package-lock.json version %d; want 2 or 3", lock.LockfileVersion)
	}
	n := 0
	var refused []string
	keys := make([]string, 0, len(lock.Packages))
	for k := range lock.Packages {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p := lock.Packages[k]
		if k == "" {
			continue
		}
		if k == "node_modules/"+subject && strings.HasPrefix(p.Resolved, "file:") && !p.Link {
			continue
		}
		n++
		dep := strings.TrimPrefix(k[strings.LastIndex(k, "node_modules/")+len("node_modules/"):], "/")
		switch {
		case p.Link:
			refused = append(refused, dep+" (link)")
		case !strings.HasPrefix(p.Resolved, "https://registry.npmjs.org/"):
			refused = append(refused, fmt.Sprintf("%s (%s)", dep, p.Resolved))
		case !strings.HasPrefix(p.Integrity, "sha512-"):
			refused = append(refused, dep+" (no sha512 integrity)")
		}
	}
	return n, refused, nil
}

var wheelNameRe = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._]*[A-Za-z0-9])?)-([A-Za-z0-9.!+_]+)(?:-[0-9][A-Za-z0-9_.]*)?-[A-Za-z0-9_.]+-[A-Za-z0-9_.]+-[A-Za-z0-9_.]+\.whl$`)

// ParseWheelName splits a wheel file name (PEP 427) into name and version.
func ParseWheelName(f string) (name, version string, ok bool) {
	m := wheelNameRe.FindStringSubmatch(f)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// NormalizeName is PEP 503 normalization.
func NormalizeName(n string) string {
	return strings.ToLower(regexp.MustCompile(`[-_.]+`).ReplaceAllString(n, "-"))
}

// TarFiles builds a small tar of regular files owned by uid 65534.
func TarFiles(files map[string][]byte) ([]byte, error) {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, n := range names {
		b := files[n]
		h := &tar.Header{Name: n, Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg, Uid: 65534, Gid: 65534, ModTime: time.Unix(0, 0)}
		if err := tw.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := tw.Write(b); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
