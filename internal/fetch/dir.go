package fetch

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/1337-llama/tool-intake/internal/subject"
)

// MaxDirFiles caps the entries packed from a dir: subject (NFR-007).
const MaxDirFiles = 50000

// packDir implements spec 002 AC-8: a deterministic tar of the directory.
// Symlinks are recorded, never followed; other non-regular files are refused.
func packDir(cfg Config, req subject.Request, dir string) (*Artifact, error) {
	root, err := filepath.Abs(req.Name)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("dir:%s is not a directory", req.Name)
	}
	var paths []string
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		if len(paths) >= MaxDirFiles {
			return fmt.Errorf("more than %d entries: %w", MaxDirFiles, ErrLimit)
		}
		paths = append(paths, p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(paths)

	out := filepath.Join(dir, "dir-subject.tar")
	f, err := os.Create(out)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	tw := tar.NewWriter(io.MultiWriter(f, h))
	var total int64
	for _, p := range paths {
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		fi, err := os.Lstat(p)
		if err != nil {
			f.Close()
			return nil, err
		}
		hdr := &tar.Header{Name: rel, ModTime: time.Unix(0, 0), Format: tar.FormatPAX}
		switch m := fi.Mode(); {
		case m.IsDir():
			hdr.Typeflag, hdr.Name, hdr.Mode = tar.TypeDir, rel+"/", 0o755
		case m&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				f.Close()
				return nil, err
			}
			hdr.Typeflag, hdr.Linkname, hdr.Mode = tar.TypeSymlink, target, 0o777
		case m.IsRegular():
			hdr.Typeflag, hdr.Size, hdr.Mode = tar.TypeReg, fi.Size(), 0o644
			if m&0o111 != 0 {
				hdr.Mode = 0o755
			}
			total += fi.Size()
			if total > cfg.MaxArtifact {
				f.Close()
				os.Remove(out)
				return nil, fmt.Errorf("directory larger than %d bytes: %w", cfg.MaxArtifact, ErrLimit)
			}
		default:
			f.Close()
			os.Remove(out)
			return nil, fmt.Errorf("%s: unsupported file type %v", rel, m.Type())
		}
		if err := tw.WriteHeader(hdr); err != nil {
			f.Close()
			return nil, err
		}
		if hdr.Typeflag == tar.TypeReg {
			src, err := os.Open(p)
			if err != nil {
				f.Close()
				return nil, err
			}
			_, err = io.CopyN(tw, src, fi.Size())
			src.Close()
			if err != nil {
				f.Close()
				return nil, err
			}
		}
	}
	if err := tw.Close(); err != nil {
		f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return &Artifact{Request: req, Path: out, File: filepath.Base(root), Integrity: "sha256:" + hex.EncodeToString(h.Sum(nil))}, nil
}
