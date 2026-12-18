// Package static holds the static rules of DESIGN.md §5.5 (spec 003). It runs
// inside the analyzer container (C1) over entries from package unpack; the
// host only parses its bounded JSON output (ParseOutput).
package static

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/unpack"
)

// Kinds of artifact.
const (
	KindNPM        = "npm"
	KindWheel      = "pypi-wheel"
	KindSdist      = "pypi-sdist"
	KindDir        = "dir"
	OutputSchema   = 1
	MaxOutputBytes = 1 << 20
)

// Output is what intake-analyze prints.
type Output struct {
	Schema   int              `json:"schema"`
	Kind     string           `json:"kind"`
	Entries  int              `json:"entries"`
	Bytes    int64            `json:"bytes"`
	Manifest Manifest         `json:"manifest"`
	Findings []report.Finding `json:"findings"`
	Skipped  []report.Skipped `json:"skipped"`
}

// Manifest is what the package declares about itself (attacker-controlled).
type Manifest struct {
	Name            string            `json:"name,omitempty"`
	Version         string            `json:"version,omitempty"`
	InstallScripts  map[string]string `json:"install_scripts,omitempty"`
	Dependencies    []string          `json:"dependencies"`
	DependencyCount int               `json:"dependency_count"`
	// Bin is npm "bin" or wheel console_scripts: command name to target.
	// The run phase picks its launch command from it (spec 006).
	Bin map[string]string `json:"bin,omitempty"`
}

var (
	// Process spawning and raw sockets (AC-7).
	procSockRe = regexp.MustCompile(`require\(\s*['"](?:node:)?(?:child_process|net|dgram)['"]\s*\)|from\s+['"](?:node:)?(?:child_process|net|dgram)['"]|\bimport\s+(?:subprocess|socket)\b|\bfrom\s+(?:subprocess|socket)\s+import\b|\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)\s*\(`)
	// Any network or process use, for install scripts (AC-5).
	netProcRe = regexp.MustCompile(procSockRe.String() + `|require\(\s*['"](?:node:)?(?:https?|tls|dns|http2)['"]\s*\)|from\s+['"](?:node:)?(?:https?|tls|dns)['"]|\bfetch\s*\(|XMLHttpRequest|\bimport\s+(?:urllib|requests|http\.client|httpx|aiohttp)\b|\bfrom\s+(?:urllib|requests|http|httpx|aiohttp)\b|\b(?:curl|wget|nc|ncat)\s|https?://`)
	// Dynamic code evaluation (AC-6).
	evalRe = regexp.MustCompile(`\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn(?:New|This)?Context\s*\(|\bexec\s*\(\s*(?:compile|base64|codecs|zlib|bytes|__import__|['"]|[a-z_]+\s*\()`)
	// Encoded blobs (AC-6).
	blobRe = regexp.MustCompile(`[A-Za-z0-9+/]{200,}={0,2}|(?:[0-9a-fA-F]{2}){100,}`)
	// Files referenced by an install script.
	scriptFileRe = regexp.MustCompile(`[A-Za-z0-9_./-]+\.(?:js|mjs|cjs|sh|py)\b`)
	// npm dependency specs that bypass the registry (AC-9).
	nonRegistryRe = regexp.MustCompile(`^(?:git\+|git:|github:|gitlab:|bitbucket:|gist:|https?:|file:|link:|\.{0,2}/)|^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:#.*)?$`)
)

var installScripts = []string{"preinstall", "install", "postinstall", "prepare"}

// hiddenRune reports bidi controls, zero-width characters, and tag characters (AC-8).
func hiddenRune(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200F, r >= 0x202A && r <= 0x202E, r >= 0x2060 && r <= 0x2064,
		r >= 0x2066 && r <= 0x2069, r == 0xFEFF, r >= 0xE0000 && r <= 0xE007F:
		return true
	}
	return false
}

func hiddenScanned(name string) bool {
	base := path.Base(name)
	switch base {
	case "package.json", "METADATA", "PKG-INFO", "README":
		return true
	}
	switch strings.ToLower(path.Ext(base)) {
	case ".md", ".markdown", ".rst", ".txt", ".yaml", ".yml":
		return true
	}
	return false
}

type analyzer struct {
	kind     string
	files    map[string][]byte
	order    []string
	findings []report.Finding
	entries  int
	bytes    int64
}

func (a *analyzer) add(check, phase, sev, detail, evidence string) {
	a.findings = append(a.findings, report.Finding{Check: check, Phase: phase, Severity: sev, Detail: detail, Evidence: evidence})
}

// Analyze runs every rule over archive b (spec 003).
func Analyze(b []byte, kind string, lim unpack.Limits) *Output {
	a := &analyzer{kind: kind, files: map[string][]byte{}}
	out := &Output{Schema: OutputSchema, Kind: kind, Manifest: Manifest{Dependencies: []string{}}, Findings: []report.Finding{}, Skipped: []report.Skipped{
		{ID: "static.typosquat", Reason: "no reference list of popular package names has been chosen yet (DESIGN.md §5.5 question 1)"},
	}}
	err := unpack.Walk(b, lim, func(e unpack.Entry) error {
		a.entries++
		a.bytes += e.Size
		if e.Unsafe != "" {
			a.add("archive.unsafe_entry", "static", report.SeverityHigh, e.Unsafe, e.Name)
		}
		if e.Text != nil {
			if _, dup := a.files[e.Name]; !dup {
				a.order = append(a.order, e.Name)
			}
			a.files[e.Name] = e.Text
		}
		return nil
	})
	var le *unpack.LimitError
	switch {
	case errors.As(err, &le):
		a.add("archive.limit", "static", report.SeverityHigh, le.Error(), "")
	case errors.Is(err, unpack.ErrFormat):
		a.add("analyzer.format", "static", report.SeverityHigh, err.Error(), "")
	case err != nil:
		a.add("analyzer.failed", "static", report.SeverityHigh, err.Error(), "")
	}
	out.Manifest = a.manifest()
	a.scanFiles()
	out.Entries, out.Bytes = a.entries, a.bytes
	sort.SliceStable(a.findings, func(i, j int) bool {
		x, y := a.findings[i], a.findings[j]
		if x.Check != y.Check {
			return x.Check < y.Check
		}
		if x.Evidence != y.Evidence {
			return x.Evidence < y.Evidence
		}
		return x.Detail < y.Detail
	})
	out.Findings = append(out.Findings, a.findings...)
	return out
}

// root finds the shallowest file with the given base name.
func (a *analyzer) root(base string) (string, bool) {
	best, depth := "", 1<<30
	for _, n := range a.order {
		if path.Base(n) == base {
			if d := strings.Count(n, "/"); d < depth {
				best, depth = n, d
			}
		}
	}
	return best, best != ""
}

func (a *analyzer) manifest() Manifest {
	m := Manifest{Dependencies: []string{}}
	switch a.kind {
	case KindNPM, KindDir:
		p, ok := a.root("package.json")
		if !ok {
			return m
		}
		var pj struct {
			Name                 string            `json:"name"`
			Version              string            `json:"version"`
			Scripts              map[string]string `json:"scripts"`
			Dependencies         map[string]string `json:"dependencies"`
			OptionalDependencies map[string]string `json:"optionalDependencies"`
			Bin                  json.RawMessage   `json:"bin"`
		}
		if err := json.Unmarshal(a.files[p], &pj); err != nil {
			a.add("static.manifest", "static", report.SeverityMedium, "package.json does not parse: "+err.Error(), p)
			return m
		}
		m.Name, m.Version = pj.Name, pj.Version
		m.Bin = npmBin(pj.Name, pj.Bin)
		dir := path.Dir(p)
		for _, s := range installScripts {
			cmd, ok := pj.Scripts[s]
			if !ok {
				continue
			}
			if m.InstallScripts == nil {
				m.InstallScripts = map[string]string{}
			}
			m.InstallScripts[s] = cmd
			sev, why := report.SeverityMedium, "runs at install"
			if hit := a.scriptUsesNetProc(dir, cmd); hit != "" {
				sev, why = report.SeverityHigh, "runs at install and uses network or process APIs ("+hit+")"
			}
			a.add("static.install_scripts", "static", sev, fmt.Sprintf("npm %s script %s: %q", s, why, cmd), p)
		}
		for _, deps := range []map[string]string{pj.Dependencies, pj.OptionalDependencies} {
			for name, spec := range deps {
				m.Dependencies = append(m.Dependencies, name+"@"+spec)
				if nonRegistryRe.MatchString(spec) {
					a.add("static.nonregistry_dependency", "static", report.SeverityMedium, fmt.Sprintf("dependency %s is not from the registry: %q", name, spec), p)
				}
			}
		}
	case KindSdist:
		if p, ok := a.root("setup.py"); ok {
			sev, why := report.SeverityMedium, "setup.py runs code when the sdist is built or installed"
			if loc := netProcRe.FindIndex(a.files[p]); loc != nil {
				sev, why = report.SeverityHigh, "setup.py runs code at install and uses network or process APIs ("+snippet(a.files[p], loc)+")"
			}
			a.add("static.install_scripts", "static", sev, why, p)
		}
		if p, ok := a.root("PKG-INFO"); ok {
			m.Name, m.Version, m.Dependencies = parseCoreMetadata(a.files[p])
		}
	case KindWheel:
		for _, n := range a.order {
			if path.Base(n) == "METADATA" && strings.HasSuffix(path.Dir(n), ".dist-info") {
				m.Name, m.Version, m.Dependencies = parseCoreMetadata(a.files[n])
			}
			if path.Base(n) == "entry_points.txt" && strings.HasSuffix(path.Dir(n), ".dist-info") {
				m.Bin = consoleScripts(a.files[n])
			}
		}
	}
	sort.Strings(m.Dependencies)
	m.DependencyCount = len(m.Dependencies)
	return m
}

func parseCoreMetadata(b []byte) (name, version string, deps []string) {
	deps = []string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			break // headers end at the first blank line
		}
		k, v, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		switch k {
		case "Name":
			name = v
		case "Version":
			version = v
		case "Requires-Dist":
			if !strings.Contains(v, "extra ==") {
				deps = append(deps, v)
			}
		}
	}
	return
}

// scriptUsesNetProc checks an install command and the files it runs.
func (a *analyzer) scriptUsesNetProc(dir, cmd string) string {
	if loc := netProcRe.FindStringIndex(cmd); loc != nil {
		return cmd[loc[0]:loc[1]]
	}
	for _, f := range scriptFileRe.FindAllString(cmd, -1) {
		p := path.Clean(path.Join(dir, f))
		if b, ok := a.files[p]; ok {
			if loc := netProcRe.FindIndex(b); loc != nil {
				return p + ": " + snippet(b, loc)
			}
		}
	}
	return ""
}

func snippet(b []byte, loc []int) string {
	s := string(b[loc[0]:loc[1]])
	if len(s) > 60 {
		s = s[:60]
	}
	return strings.TrimSpace(s)
}

func (a *analyzer) scanFiles() {
	for _, n := range a.order {
		b := a.files[n]
		if loc := evalRe.FindIndex(b); loc != nil {
			if blobRe.Match(b) {
				a.add("static.dynamic_eval", "static", report.SeverityHigh, "dynamic code evaluation ("+snippet(b, loc)+") in a file that also holds an encoded blob", n)
			} else {
				a.add("static.dynamic_eval", "static", report.SeverityMedium, "dynamic code evaluation ("+snippet(b, loc)+")", n)
			}
		}
		if loc := procSockRe.FindIndex(b); loc != nil {
			a.add("static.process_network", "static", report.SeverityMedium, "process spawning or raw sockets ("+snippet(b, loc)+")", n)
		}
		if hiddenScanned(n) {
			if cps := hiddenCodePoints(b); len(cps) > 0 {
				a.add("static.hidden_unicode", "static", report.SeverityMedium, "hidden characters: "+strings.Join(cps, " "), n)
			}
		}
	}
}

func hiddenCodePoints(b []byte) []string {
	seen := map[rune]bool{}
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")) // a leading BOM is legitimate
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if hiddenRune(r) {
			seen[r] = true
		}
		b = b[size:]
	}
	var out []string
	for r := range seen {
		out = append(out, fmt.Sprintf("U+%04X", r))
	}
	sort.Strings(out)
	return out
}

// ParseOutput reads the analyzer's JSON on the host (spec 003 AC-11).
func ParseOutput(b []byte) (*Output, error) {
	if len(b) > MaxOutputBytes {
		return nil, fmt.Errorf("analyzer output larger than %d bytes", MaxOutputBytes)
	}
	var o Output
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&o); err != nil {
		return nil, fmt.Errorf("analyzer output: %w", err)
	}
	if o.Schema != OutputSchema || o.Findings == nil || o.Skipped == nil {
		return nil, errors.New("analyzer output: wrong schema or missing arrays")
	}
	for i, f := range o.Findings {
		switch f.Severity {
		case report.SeverityLow, report.SeverityMedium, report.SeverityHigh:
		default:
			return nil, fmt.Errorf("analyzer output: findings[%d] has severity %q", i, f.Severity)
		}
		if f.Check == "" {
			return nil, fmt.Errorf("analyzer output: findings[%d] has no check", i)
		}
	}
	return &o, nil
}

// Failed is the finding for an analyzer that crashed, timed out, or printed
// something unusable: a failure, never a pass (T-14).
func Failed(err error) report.Finding {
	return report.Finding{Check: "analyzer.failed", Phase: "static", Severity: report.SeverityHigh, Detail: err.Error()}
}

// KindFor picks the analyzer kind from the ecosystem and published file name.
func KindFor(ecosystem, file string) string {
	switch ecosystem {
	case "npm":
		return KindNPM
	case "dir":
		return KindDir
	case "pypi":
		if strings.HasSuffix(file, ".whl") {
			return KindWheel
		}
		return KindSdist
	}
	return ""
}

// binNameRe limits command names to what is safe as a path element.
var binNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// npmBin reads package.json "bin": a string (named after the package) or
// an object of name to path.
func npmBin(pkg string, raw json.RawMessage) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	out := map[string]string{}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		name := pkg[strings.LastIndex(pkg, "/")+1:]
		if binNameRe.MatchString(name) && one != "" {
			out[name] = one
		}
	} else {
		var many map[string]string
		json.Unmarshal(raw, &many)
		for k, v := range many {
			if binNameRe.MatchString(k) && v != "" {
				out[k] = v
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// consoleScripts reads the [console_scripts] section of entry_points.txt.
func consoleScripts(b []byte) map[string]string {
	out := map[string]string{}
	in := false
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			in = line == "[console_scripts]"
			continue
		}
		if !in || line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if k = strings.TrimSpace(k); ok && binNameRe.MatchString(k) {
			out[k] = strings.TrimSpace(v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
