// Package differ compares a run with the subject's baseline in the catalog
// (DESIGN.md §5.11, §6.4, FR-008): tools, prompts, and resource templates
// added, removed, or changed (with a structural diff of the snapshot);
// dependencies added, removed, or changed; new install scripts; new network
// destinations; and a changed publisher identity.
//
// Both sides are read from run directories. Every string in them came from
// the subject, so the report renderer escapes them (NFR-008).
package differ

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/1337-llama/tool-intake/internal/report"
	"github.com/1337-llama/tool-intake/internal/rundir"
	"github.com/1337-llama/tool-intake/internal/sinkhole"
	"github.com/1337-llama/tool-intake/internal/subject"
)

// MaxPaths caps the structural differences listed for one item.
const MaxPaths = 10

// Diff returns the changes from base to cur, in a fixed order: items,
// dependencies, install scripts, network destinations, publisher.
func Diff(base, cur *rundir.Run) []report.Change {
	var out []report.Change
	out = append(out, items(base.Observed, cur.Observed)...)
	out = append(out, deps(base, cur)...)
	out = append(out, scripts(base, cur)...)
	out = append(out, destinations(base.Events, cur.Events)...)
	if base.Report != nil && cur.Report != nil && publisher(base.Report.Provenance.SignedBy) != publisher(cur.Report.Provenance.SignedBy) {
		out = append(out, report.Change{Kind: "changed", Item: "publisher",
			Detail: fmt.Sprintf("%s → %s", orNone(base.Report.Provenance.SignedBy), orNone(cur.Report.Provenance.SignedBy))})
	}
	return out
}

// publisher is the signing workflow without its ref, which changes with
// every release tag.
func publisher(signedBy string) string {
	p, _, _ := strings.Cut(signedBy, "@")
	return p
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

type obsItem struct {
	Fingerprint string          `json:"fingerprint"`
	Snapshot    json.RawMessage `json:"snapshot"`
}

type observed struct {
	Metadata *obsItem            `json:"metadata"`
	Tools    map[string]*obsItem `json:"tools"`
	Kinds    map[string]struct {
		Items map[string]*obsItem `json:"items"`
	} `json:"kinds"`
}

var kindLabel = map[string]string{"prompt": "prompt", "resource_template": "resource template"}

func flatten(b []byte) map[string]*obsItem {
	out := map[string]*obsItem{}
	var o observed
	if len(b) == 0 || json.Unmarshal(b, &o) != nil {
		return out
	}
	if o.Metadata != nil {
		out["metadata"] = o.Metadata
	}
	for n, it := range o.Tools {
		out[fmt.Sprintf("tool %q", n)] = it
	}
	for k, kind := range o.Kinds {
		label := kindLabel[k]
		if label == "" {
			label = k
		}
		for n, it := range kind.Items {
			out[fmt.Sprintf("%s %q", label, n)] = it
		}
	}
	return out
}

func items(a, b []byte) []report.Change {
	old, cur := flatten(a), flatten(b)
	var out []report.Change
	for _, k := range sortedKeys(old, cur) {
		o, c := old[k], cur[k]
		switch {
		case o == nil:
			out = append(out, report.Change{Kind: "added", Item: k})
		case c == nil:
			out = append(out, report.Change{Kind: "removed", Item: k})
		case o.Fingerprint != c.Fingerprint:
			out = append(out, report.Change{Kind: "changed", Item: k, Detail: structural(o.Snapshot, c.Snapshot)})
		}
	}
	return out
}

func sortedKeys[V any](ms ...map[string]V) []string {
	set := map[string]bool{}
	for _, m := range ms {
		for k := range m {
			set[k] = true
		}
	}
	keys := make([]string, 0, len(set))
	for k := range set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// structural lists the JSON Pointer paths that differ between two
// snapshots, capped at MaxPaths.
func structural(a, b []byte) string {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return "definition changed"
	}
	var paths []string
	walk("", x, y, &paths)
	sort.SliceStable(paths, func(i, j int) bool { return pathOf(paths[i]) < pathOf(paths[j]) })
	if len(paths) == 0 {
		return "definition changed"
	}
	if len(paths) > MaxPaths {
		n := len(paths) - MaxPaths
		paths = append(paths[:MaxPaths:MaxPaths], fmt.Sprintf("and %d more", n))
	}
	return strings.Join(paths, "; ")
}

func pathOf(s string) string { _, p, _ := strings.Cut(s, " "); return p }

func esc(k string) string { return strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1") }

func walk(p string, x, y any, out *[]string) {
	if len(*out) > 1000 {
		return
	}
	xm, xok := x.(map[string]any)
	ym, yok := y.(map[string]any)
	if xok && yok {
		for _, k := range sortedKeys(xm, ym) {
			xv, xin := xm[k]
			yv, yin := ym[k]
			switch {
			case !xin:
				*out = append(*out, "added "+p+"/"+esc(k))
			case !yin:
				*out = append(*out, "removed "+p+"/"+esc(k))
			default:
				walk(p+"/"+esc(k), xv, yv, out)
			}
		}
		return
	}
	xa, xok := x.([]any)
	ya, yok := y.([]any)
	if xok && yok {
		for i := 0; i < max(len(xa), len(ya)); i++ {
			ip := fmt.Sprintf("%s/%d", p, i)
			switch {
			case i >= len(xa):
				*out = append(*out, "added "+ip)
			case i >= len(ya):
				*out = append(*out, "removed "+ip)
			default:
				walk(ip, xa[i], ya[i], out)
			}
		}
		return
	}
	xb, _ := json.Marshal(x)
	yb, _ := json.Marshal(y)
	if !bytes.Equal(xb, yb) {
		if p == "" {
			p = "/"
		}
		*out = append(*out, "changed "+p)
	}
}

// lockDeps reads name → version from a lockfile written by the prefetch.
func lockDeps(name string, b []byte) map[string]string {
	out := map[string]string{}
	switch name {
	case rundir.NPMLock:
		var lock struct {
			Packages map[string]struct {
				Version string `json:"version"`
			} `json:"packages"`
		}
		if json.Unmarshal(b, &lock) != nil {
			return out
		}
		for k, p := range lock.Packages {
			i := strings.LastIndex(k, "node_modules/")
			if i < 0 {
				continue
			}
			dep := k[i+len("node_modules/"):]
			// The same package can appear at several depths; list each
			// version once.
			if v, ok := out[dep]; ok && v != p.Version {
				vs := strings.Split(v, ", ")
				if !slices.Contains(vs, p.Version) {
					vs = append(vs, p.Version)
					sort.Strings(vs)
				}
				out[dep] = strings.Join(vs, ", ")
				continue
			}
			out[dep] = p.Version
		}
	case rundir.PipLock:
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) == 0 {
				continue
			}
			if n, v, ok := strings.Cut(f[0], "=="); ok {
				out[n] = v
			}
		}
	}
	return out
}

func deps(base, cur *rundir.Run) []report.Change {
	old, now := lockDeps(base.LockName, base.Lock), lockDeps(cur.LockName, cur.Lock)
	var out []report.Change
	for _, k := range sortedKeys(old, now) {
		o, ok1 := old[k]
		n, ok2 := now[k]
		switch {
		case !ok1:
			out = append(out, report.Change{Kind: "added", Item: "dependency " + k, Detail: n})
		case !ok2:
			out = append(out, report.Change{Kind: "removed", Item: "dependency " + k, Detail: o})
		case o != n:
			out = append(out, report.Change{Kind: "changed", Item: "dependency " + k, Detail: o + " → " + n})
		}
	}
	return out
}

func scripts(base, cur *rundir.Run) []report.Change {
	get := func(r *rundir.Run) map[string]string {
		if r.Static == nil {
			return nil
		}
		return r.Static.Manifest.InstallScripts
	}
	old, now := get(base), get(cur)
	var out []report.Change
	for _, k := range sortedKeys(old, now) {
		o, ok1 := old[k]
		n, ok2 := now[k]
		switch {
		case !ok1:
			out = append(out, report.Change{Kind: "added", Item: "install script " + k, Detail: n})
		case ok2 && o != n:
			out = append(out, report.Change{Kind: "changed", Item: "install script " + k, Detail: n})
		}
	}
	return out
}

// destination names a sinkhole record by what the subject asked for, not
// by the per-run address the sinkhole handed out.
func destination(e sinkhole.Event) string {
	host := e.OrigDst
	if e.Name != "" {
		host = e.Name
	}
	switch e.Proto {
	case sinkhole.ProtoDNS:
		return "dns " + e.Name
	case sinkhole.ProtoTCP, sinkhole.ProtoUDP:
		return fmt.Sprintf("%s %s:%d", e.Proto, host, e.OrigPort)
	}
	return ""
}

func destinations(base, cur []sinkhole.Event) []report.Change {
	seen := map[string]bool{}
	for _, e := range base {
		seen[destination(e)] = true
	}
	added := map[string]bool{}
	for _, e := range cur {
		if d := destination(e); d != "" && !seen[d] {
			added[d] = true
		}
	}
	var out []report.Change
	for _, d := range sortedKeys(added) {
		out = append(out, report.Change{Kind: "added", Item: "network destination " + d})
	}
	return out
}

// ErrUnsafePath is returned for a name that can't be used as a catalog path.
var ErrUnsafePath = errors.New("unsafe catalog path")

// PackageDir returns the catalog directory of a package (§6.4): npm scopes
// are one directory level, PyPI names are PEP 503 normalized.
func PackageDir(catalog, eco, name string) (string, error) {
	req, err := subject.Parse(eco + ":" + name + "@1.0.0")
	if err != nil || req.Ecosystem == subject.Dir {
		return "", fmt.Errorf("%w: %s:%s", ErrUnsafePath, eco, name)
	}
	parts := []string{eco}
	if eco == subject.PyPI {
		parts = append(parts, subject.NormalizePyPI(name))
	} else {
		parts = append(parts, strings.Split(name, "/")...)
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || strings.ContainsAny(p, "/\\\x00") {
			return "", fmt.Errorf("%w: %q", ErrUnsafePath, name)
		}
	}
	return filepath.Join(append([]string{catalog}, parts...)...), nil
}

// NoLinks refuses a path any of whose components below root is a symlink.
func NoLinks(root, p string) error {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return err
	}
	cur := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%w: %s is not a plain directory", ErrUnsafePath, cur)
		}
	}
	return nil
}

// Baseline returns the highest version directory of the package in the
// catalog other than exclude (the version being checked), or "" if none.
func Baseline(catalog, eco, name, exclude string) (dir, version string, err error) {
	pkg, err := PackageDir(catalog, eco, name)
	if err != nil {
		return "", "", err
	}
	if err := NoLinks(catalog, pkg); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", "", nil
		}
		return "", "", err
	}
	ents, err := os.ReadDir(pkg)
	if err != nil {
		return "", "", err
	}
	for _, e := range ents {
		v := e.Name()
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 || !validVersion(eco, v) || (exclude != "" && compareVersions(eco, v, exclude) == 0) {
			continue
		}
		if version == "" || compareVersions(eco, v, version) > 0 {
			version = v
		}
	}
	if version == "" {
		return "", "", nil
	}
	return filepath.Join(pkg, version), version, nil
}
