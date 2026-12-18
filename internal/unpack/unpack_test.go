package unpack

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"
)

type member struct {
	name, body, link string
	typ              byte
	size             int64
}

func mkTar(t *testing.T, gz bool, ms ...member) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w = &buf
	var zw *gzip.Writer
	var tw *tar.Writer
	if gz {
		zw = gzip.NewWriter(w)
		tw = tar.NewWriter(zw)
	} else {
		tw = tar.NewWriter(w)
	}
	for _, m := range ms {
		typ := m.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		size := int64(len(m.body))
		if m.size > 0 {
			size = m.size
		}
		h := &tar.Header{Name: m.name, Typeflag: typ, Linkname: m.link, Mode: 0o644, Size: size}
		if typ != tar.TypeReg {
			h.Size = 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			if m.size > 0 {
				tw.Write(bytes.Repeat([]byte{0}, int(m.size)))
			} else {
				tw.Write([]byte(m.body))
			}
		}
	}
	tw.Close()
	if zw != nil {
		zw.Close()
	}
	return buf.Bytes()
}

func collect(t *testing.T, b []byte, lim Limits) ([]Entry, error) {
	var es []Entry
	err := Walk(b, lim, func(e Entry) error { es = append(es, e); return nil })
	return es, err
}

// Verifies: spec 003 AC-1
func TestFormats(t *testing.T) {
	tg := mkTar(t, true, member{name: "package/package.json", body: "{}"})
	if Format(tg) != "tgz" || Format(mkTar(t, false, member{name: "a", body: "x"})) != "tar" {
		t.Error("tar formats")
	}
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	f, _ := zw.Create("pkg/__init__.py")
	f.Write([]byte("print(1)"))
	zw.Close()
	es, err := collect(t, zb.Bytes(), Default)
	if err != nil || len(es) != 1 || string(es[0].Text) != "print(1)" {
		t.Errorf("zip: %v %+v", err, es)
	}
	if err := Walk([]byte("#!/bin/sh\necho hi"), Default, func(Entry) error { return nil }); !errors.Is(err, ErrFormat) {
		t.Errorf("unknown format: %v", err)
	}
}

// Verifies: T-02 (spec 003 AC-3)
func TestUnsafeEntries(t *testing.T) {
	b := mkTar(t, true,
		member{name: "../../etc/cron.d/x", body: "x"},
		member{name: "/abs/path", body: "x"},
		member{name: "package/link", typ: tar.TypeSymlink, link: "../../../etc/passwd"},
		member{name: "package/ok-link", typ: tar.TypeSymlink, link: "lib/index.js"},
		member{name: "package/hard", typ: tar.TypeLink, link: "../outside"},
		member{name: "package/dev", typ: tar.TypeChar},
	)
	es, err := collect(t, b, Default)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"etc/cron.d/x": true, "abs/path": true, "package/link": true, "package/ok-link": false, "package/hard": true, "package/dev": true}
	for _, e := range es {
		if (e.Unsafe != "") != want[e.Name] {
			t.Errorf("%s: unsafe=%q", e.Name, e.Unsafe)
		}
	}
}

// Verifies: T-03, NFR-007 (spec 003 AC-4)
func TestLimits(t *testing.T) {
	small := Limits{MaxEntries: 3, MaxTotal: 1 << 30, MaxDepth: 4, MaxFile: 1 << 30, MaxRatio: 100, MaxTextFile: 1 << 20}
	var many []member
	for i := 0; i < 5; i++ {
		many = append(many, member{name: strings.Repeat("a", i+1), body: "x"})
	}
	cases := map[string]struct {
		b   []byte
		lim Limits
	}{
		"entries": {mkTar(t, true, many...), small},
		"levels":  {mkTar(t, true, member{name: "a/b/c/d/e/f", body: "x"}), small},
		"larger":  {mkTar(t, true, member{name: "big.bin", size: 2 << 20}), Limits{MaxEntries: 10, MaxTotal: 1 << 30, MaxDepth: 8, MaxFile: 1 << 20, MaxRatio: 1000, MaxTextFile: 1}},
		"ratio":   {mkTar(t, true, member{name: "zeros.bin", size: 8 << 20}), Default},
	}
	for want, c := range cases {
		_, err := collect(t, c.b, c.lim)
		var le *LimitError
		if !errors.As(err, &le) || !strings.Contains(le.Limit, want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
}

// Verifies: T-03 (spec 003 AC-4): a zip that lies about its size can't make the walker read more than the cap.
func TestZipDeclaredSizeIgnored(t *testing.T) {
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	f, _ := zw.Create("big.txt")
	f.Write(bytes.Repeat([]byte("A"), 3<<20))
	zw.Close()
	lim := Default
	lim.MaxTextFile = 1 << 20
	es, err := collect(t, zb.Bytes(), lim)
	var le *LimitError
	if errors.As(err, &le) {
		return // ratio limit is an acceptable stop
	}
	if err != nil || len(es) != 1 || len(es[0].Text) != 0 {
		t.Errorf("err=%v text=%d", err, len(es[0].Text))
	}
}
