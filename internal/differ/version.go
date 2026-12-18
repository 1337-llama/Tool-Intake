package differ

import (
	"math/big"
	"regexp"
	"strings"
)

var (
	semverRe = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)
	pep440Re = regexp.MustCompile(`(?i)^(?:([0-9]+)!)?([0-9]+(?:\.[0-9]+)*)(?:(a|b|rc)([0-9]+))?(?:\.post([0-9]+))?(?:\.dev([0-9]+))?$`)
)

// validVersion reports whether v is a version directory name for the ecosystem.
func validVersion(eco, v string) bool {
	if eco == "pypi" {
		return pep440Re.MatchString(v)
	}
	return semverRe.MatchString(v)
}

// compareVersions orders two valid versions: SemVer 2.0.0 §11 for npm,
// PEP 440 for PyPI (the forms the resolver accepts: epoch, release, one
// pre-release, post, dev).
func compareVersions(eco, a, b string) int {
	if eco == "pypi" {
		return comparePEP440(a, b)
	}
	return compareSemver(a, b)
}

func num(s string) *big.Int {
	n, _ := new(big.Int).SetString(s, 10)
	if n == nil {
		n = new(big.Int)
	}
	return n
}

func compareSemver(a, b string) int {
	ma, mb := semverRe.FindStringSubmatch(a), semverRe.FindStringSubmatch(b)
	if ma == nil || mb == nil {
		return strings.Compare(a, b)
	}
	for i := 1; i <= 3; i++ {
		if c := num(ma[i]).Cmp(num(mb[i])); c != 0 {
			return c
		}
	}
	pa, pb := ma[4], mb[4]
	switch {
	case pa == pb:
		return 0
	case pa == "":
		return 1
	case pb == "":
		return -1
	}
	xa, xb := strings.Split(pa, "."), strings.Split(pb, ".")
	for i := 0; i < len(xa) && i < len(xb); i++ {
		na, nb := isNum(xa[i]), isNum(xb[i])
		switch {
		case na && nb:
			if c := num(xa[i]).Cmp(num(xb[i])); c != 0 {
				return c
			}
		case na:
			return -1
		case nb:
			return 1
		default:
			if c := strings.Compare(xa[i], xb[i]); c != 0 {
				return c
			}
		}
	}
	return cmpInt(len(xa), len(xb))
}

func isNum(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// pepKey splits a PEP 440 version into comparable parts.
type pepKey struct {
	epoch   *big.Int
	release []*big.Int
	pre     int // 0 dev-only release, 1 a, 2 b, 3 rc, 4 none
	preN    *big.Int
	post    *big.Int // -1 when none
	dev     *big.Int // nil when none
}

func parsePEP(v string) (pepKey, bool) {
	m := pep440Re.FindStringSubmatch(v)
	if m == nil {
		return pepKey{}, false
	}
	k := pepKey{epoch: num(m[1]), pre: 4, preN: new(big.Int), post: big.NewInt(-1)}
	for _, p := range strings.Split(m[2], ".") {
		k.release = append(k.release, num(p))
	}
	for len(k.release) > 1 && k.release[len(k.release)-1].Sign() == 0 {
		k.release = k.release[:len(k.release)-1]
	}
	if m[3] != "" {
		k.pre = map[string]int{"a": 1, "b": 2, "rc": 3}[strings.ToLower(m[3])]
		k.preN = num(m[4])
	}
	if m[5] != "" {
		k.post = num(m[5])
	}
	if m[6] != "" {
		k.dev = num(m[6])
		if m[3] == "" && m[5] == "" {
			k.pre = 0 // 1.0.dev1 sorts before 1.0a1
		}
	}
	return k, true
}

func comparePEP440(a, b string) int {
	ka, oka := parsePEP(a)
	kb, okb := parsePEP(b)
	if !oka || !okb {
		return strings.Compare(a, b)
	}
	if c := ka.epoch.Cmp(kb.epoch); c != 0 {
		return c
	}
	for i := 0; i < max(len(ka.release), len(kb.release)); i++ {
		x, y := new(big.Int), new(big.Int)
		if i < len(ka.release) {
			x = ka.release[i]
		}
		if i < len(kb.release) {
			y = kb.release[i]
		}
		if c := x.Cmp(y); c != 0 {
			return c
		}
	}
	if c := cmpInt(ka.pre, kb.pre); c != 0 {
		return c
	}
	if c := ka.preN.Cmp(kb.preN); c != 0 {
		return c
	}
	if c := ka.post.Cmp(kb.post); c != 0 {
		return c
	}
	switch {
	case ka.dev == nil && kb.dev == nil:
		return 0
	case ka.dev == nil:
		return 1
	case kb.dev == nil:
		return -1
	}
	return ka.dev.Cmp(kb.dev)
}
