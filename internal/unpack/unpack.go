// Package unpack walks an archive's entries in memory, with limits, without
// writing anything to disk (spec 003 AC-1 to AC-4; T-02, T-03).
package unpack

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
)

// Limits bound what Walk reads (DESIGN.md §5.5 defaults).
type Limits struct {
	MaxEntries  int
	MaxTotal    int64 // uncompressed bytes
	MaxDepth    int
	MaxFile     int64
	MaxRatio    int64 // uncompressed : compressed
	MaxTextFile int64 // bytes of one text file kept in memory
}

// Default is the design's default limits.
var Default = Limits{MaxEntries: 50000, MaxTotal: 500 << 20, MaxDepth: 32, MaxFile: 50 << 20, MaxRatio: 100, MaxTextFile: 2 << 20}

// Entry is one archive member as the rules see it.
type Entry struct {
	Name   string // cleaned, slash-separated, relative to the archive root
	Size   int64
	Mode   string // "file", "dir", "symlink", "hardlink", "other"
	Link   string
	Text   []byte // contents, only for text-like regular files within MaxTextFile
	Unsafe string // non-empty: why the entry is unsafe (T-02)
}

// LimitError names the limit that stopped the walk.
type LimitError struct{ Limit string }

func (e *LimitError) Error() string { return "archive limit exceeded: " + e.Limit }

// ErrFormat is returned for bytes that are not a supported archive.
var ErrFormat = errors.New("not a gzip tar, zip, or tar archive")

// Format names the archive type.
func Format(b []byte) string {
	switch {
	case len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b:
		return "tgz"
	case len(b) >= 4 && string(b[:4]) == "PK\x03\x04":
		return "zip"
	case len(b) >= 262 && string(b[257:262]) == "ustar":
		return "tar"
	}
	return ""
}

var textExt = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".mts": true, ".cts": true, ".jsx": true, ".tsx": true,
	".py": true, ".pyw": true, ".json": true, ".md": true, ".markdown": true, ".txt": true, ".rst": true,
	".sh": true, ".bash": true, ".yaml": true, ".yml": true, ".toml": true, ".cfg": true, ".ini": true, ".html": true,
}

// IsText reports whether a file's contents are read for the rules.
func IsText(name string) bool {
	base := path.Base(name)
	switch base {
	case "METADATA", "PKG-INFO", "README", "LICENSE", "setup.py", "package.json", "Makefile":
		return true
	}
	return textExt[strings.ToLower(path.Ext(base))]
}

// Walk reads archive b and calls fn for each entry, in archive order. It stops
// with a *LimitError when a limit is hit.
func Walk(b []byte, lim Limits, fn func(Entry) error) error {
	switch Format(b) {
	case "tgz":
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return fmt.Errorf("%w: %v", ErrFormat, err)
		}
		defer zr.Close()
		return walkTar(zr, int64(len(b)), lim, fn)
	case "tar":
		return walkTar(bytes.NewReader(b), int64(len(b)), lim, fn)
	case "zip":
		return walkZip(b, lim, fn)
	}
	return ErrFormat
}

type budget struct {
	lim        Limits
	compressed int64
	entries    int
	total      int64
}

func (bg *budget) add(size int64) error {
	bg.entries++
	if bg.entries > bg.lim.MaxEntries {
		return &LimitError{fmt.Sprintf("more than %d entries", bg.lim.MaxEntries)}
	}
	if size > bg.lim.MaxFile {
		return &LimitError{fmt.Sprintf("a file larger than %d bytes", bg.lim.MaxFile)}
	}
	bg.total += size
	if bg.total > bg.lim.MaxTotal {
		return &LimitError{fmt.Sprintf("more than %d bytes uncompressed", bg.lim.MaxTotal)}
	}
	if bg.compressed > 0 && bg.total > 1<<20 && bg.total/bg.compressed > bg.lim.MaxRatio {
		return &LimitError{fmt.Sprintf("compression ratio above %d:1", bg.lim.MaxRatio)}
	}
	return nil
}

// clean validates an entry name; unsafe is non-empty when it escapes the root.
func clean(name string, lim Limits) (string, string, error) {
	n := strings.ReplaceAll(name, "\\", "/")
	unsafe := ""
	if strings.HasPrefix(n, "/") || (len(n) > 1 && n[1] == ':') {
		unsafe = "absolute path"
	}
	for _, seg := range strings.Split(n, "/") {
		if seg == ".." {
			unsafe = "path with .."
		}
	}
	c := strings.TrimPrefix(path.Clean("/"+n), "/")
	if strings.Count(c, "/")+1 > lim.MaxDepth {
		return c, unsafe, &LimitError{fmt.Sprintf("more than %d directory levels", lim.MaxDepth)}
	}
	return c, unsafe, nil
}

// linkEscapes reports whether a link target leaves the archive root.
func linkEscapes(entry, target string) bool {
	if strings.HasPrefix(target, "/") {
		return true
	}
	joined := path.Clean(path.Join(path.Dir(entry), target))
	return joined == ".." || strings.HasPrefix(joined, "../")
}

func readText(r io.Reader, e *Entry, lim Limits) error {
	if !IsText(e.Name) || e.Size > lim.MaxTextFile {
		_, err := io.CopyN(io.Discard, r, e.Size)
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	buf, err := io.ReadAll(io.LimitReader(r, lim.MaxTextFile))
	if err != nil {
		return err
	}
	e.Text = buf
	return nil
}

func walkTar(r io.Reader, compressed int64, lim Limits, fn func(Entry) error) error {
	tr := tar.NewReader(r)
	bg := &budget{lim: lim, compressed: compressed}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ErrFormat, err)
		}
		name, unsafe, err := clean(h.Name, lim)
		if err != nil {
			return err
		}
		if err := bg.add(h.Size); err != nil {
			return err
		}
		e := Entry{Name: name, Size: h.Size, Unsafe: unsafe}
		switch h.Typeflag {
		case tar.TypeReg:
			e.Mode = "file"
			if err := readText(tr, &e, lim); err != nil {
				return err
			}
		case tar.TypeDir:
			e.Mode = "dir"
		case tar.TypeSymlink:
			e.Mode, e.Link = "symlink", h.Linkname
			if linkEscapes(name, h.Linkname) {
				e.Unsafe = "symlink leaves the archive root"
			}
		case tar.TypeLink:
			e.Mode, e.Link = "hardlink", h.Linkname
			if l, u, _ := clean(h.Linkname, lim); u != "" || strings.HasPrefix(l, "../") {
				e.Unsafe = "hard link leaves the archive root"
			}
		case tar.TypeXGlobalHeader, tar.TypeXHeader:
			continue
		default:
			e.Mode = "other"
			e.Unsafe = "device, FIFO, or other special file"
		}
		if err := fn(e); err != nil {
			return err
		}
	}
}

func walkZip(b []byte, lim Limits, fn func(Entry) error) error {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrFormat, err)
	}
	bg := &budget{lim: lim, compressed: int64(len(b))}
	for _, f := range zr.File {
		name, unsafe, err := clean(f.Name, lim)
		if err != nil {
			return err
		}
		size := int64(f.UncompressedSize64)
		if f.UncompressedSize64 > uint64(lim.MaxTotal) {
			size = lim.MaxTotal + 1
		}
		if err := bg.add(size); err != nil {
			return err
		}
		e := Entry{Name: name, Size: size, Unsafe: unsafe}
		m := f.Mode()
		switch {
		case m.IsDir():
			e.Mode = "dir"
		case m&fs.ModeSymlink != 0:
			e.Mode = "symlink"
			e.Unsafe = "symlink in a zip archive"
		case m.IsRegular():
			e.Mode = "file"
			rc, err := f.Open()
			if err != nil {
				return fmt.Errorf("%w: %v", ErrFormat, err)
			}
			// Never trust the declared size: read at most the cap plus one byte.
			lr := &io.LimitedReader{R: rc, N: lim.MaxFile + 1}
			err = readText(lr, &e, lim)
			rc.Close()
			if err != nil {
				return fmt.Errorf("%w: %v", ErrFormat, err)
			}
		default:
			e.Mode = "other"
			e.Unsafe = "special file"
		}
		if err := fn(e); err != nil {
			return err
		}
	}
	return nil
}
