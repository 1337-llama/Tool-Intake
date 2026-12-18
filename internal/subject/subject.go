// Package subject parses and validates an intake request (FR-001, spec 002).
package subject

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Ecosystems.
const (
	NPM  = "npm"
	PyPI = "pypi"
	Dir  = "dir"
)

// Request is a parsed, validated intake request.
type Request struct {
	Ecosystem string
	Name      string // npm: as published (may include @scope/); pypi: as given; dir: absolute or relative path
	Version   string // empty for dir
}

func (r Request) String() string {
	if r.Ecosystem == Dir {
		return "dir:" + r.Name
	}
	return r.Ecosystem + ":" + r.Name + "@" + r.Version
}

// ErrUsage marks a request that is malformed rather than failed.
var ErrUsage = errors.New("usage")

func usagef(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrUsage}, a...)...)
}

// SemVer 2.0.0, exact (semver.org recommended regular expression).
var semverRe = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$`)

// PEP 440 public version (canonical form, case-insensitive), no local segment.
var pep440Re = regexp.MustCompile(`(?i)^([1-9][0-9]*!)?(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*((a|b|rc)(0|[1-9][0-9]*))?(\.post(0|[1-9][0-9]*))?(\.dev(0|[1-9][0-9]*))?$`)

// npm package names: lowercase, URL-safe, optional scope, at most 214 characters.
var npmNameRe = regexp.MustCompile(`^(@[a-z0-9-~][a-z0-9-._~]*/)?[a-z0-9-~][a-z0-9-._~]*$`)

// PyPI names: core metadata "Name" pattern.
var pypiNameRe = regexp.MustCompile(`(?i)^([A-Z0-9]|[A-Z0-9][A-Z0-9._-]*[A-Z0-9])$`)

// Parse validates a request string (spec 002 AC-1 to AC-3).
func Parse(s string) (Request, error) {
	eco, rest, ok := strings.Cut(s, ":")
	if !ok {
		return Request{}, usagef("%q: want npm:<name>@<version>, pypi:<name>@<version>, or dir:<path>", s)
	}
	switch eco {
	case Dir:
		if rest == "" {
			return Request{}, usagef("dir: needs a path")
		}
		return Request{Ecosystem: Dir, Name: rest}, nil
	case NPM, PyPI:
	default:
		return Request{}, usagef("unknown ecosystem %q", eco)
	}
	at := strings.LastIndex(rest, "@")
	if at <= 0 {
		return Request{}, usagef("%q has no exact version (FR-001)", s)
	}
	name, ver := rest[:at], rest[at+1:]
	switch eco {
	case NPM:
		if len(name) > 214 || !npmNameRe.MatchString(name) {
			return Request{}, usagef("%q is not a valid npm package name", name)
		}
		if !semverRe.MatchString(ver) {
			return Request{}, usagef("%q is not an exact SemVer version; ranges and dist-tags are refused (FR-001)", ver)
		}
	case PyPI:
		if !pypiNameRe.MatchString(name) {
			return Request{}, usagef("%q is not a valid PyPI project name", name)
		}
		if !pep440Re.MatchString(ver) {
			return Request{}, usagef("%q is not a single exact PEP 440 version; specifiers are refused (FR-001)", ver)
		}
	}
	return Request{Ecosystem: eco, Name: name, Version: ver}, nil
}

var pep503Re = regexp.MustCompile(`[-_.]+`)

// NormalizePyPI returns the PEP 503 normalized project name.
func NormalizePyPI(name string) string {
	return strings.ToLower(pep503Re.ReplaceAllString(name, "-"))
}
