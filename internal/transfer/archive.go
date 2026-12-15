package transfer

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/klauspost/compress/zstd"
)

const (
	execPerm = 0o755
	// zstd decoder bounds, so a crafted frame cannot demand huge buffers.
	maxZstdWindow = 64 << 20
	maxZstdMemory = 256 << 20
	// Archive path bounds: os.Root walks one component at a time, so the OS
	// PATH_MAX would not stop an absurdly deep or long path on its own.
	maxPathBytes = 4096
	maxPathDepth = 64
)

// ErrUnsafeArchive reports a directory archive that tries to escape its
// target, contains links or devices, or exceeds the extraction limits.
var ErrUnsafeArchive = errors.New("transfer: unsafe or oversized archive")

// Limits bound what one archive may extract. Every file and every directory
// (including ones created implicitly for a file's parents) is an entry.
type Limits struct {
	MaxBytes   int64
	MaxEntries int
}

// Pack writes srcDir's regular files and directories to w as tar.zst, with
// paths relative to srcDir. Symlinks, special files and names a receiver
// would reject are skipped (with their subtrees) and counted. Files are
// opened through an os.Root, so a file swapped for a link while packing
// cannot pull in data from outside srcDir.
func Pack(srcDir string, w io.Writer) (skipped int, err error) {
	src, err := os.OpenRoot(srcDir)
	if err != nil {
		return 0, fmt.Errorf("transfer: open %s: %w", srcDir, err)
	}
	defer src.Close()
	zw, err := zstd.NewWriter(w)
	if err != nil {
		return 0, fmt.Errorf("transfer: zstd: %w", err)
	}
	tw := tar.NewWriter(zw)
	walkErr := filepath.WalkDir(srcDir, func(p string, de fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == srcDir {
			return nil
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		if n, err := entryName(name); err != nil || n == "" || (!de.IsDir() && !de.Type().IsRegular()) {
			skipped++
			if de.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if de.IsDir() {
			info, err := de.Info()
			if err != nil {
				return err
			}
			return tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeDir, Name: name + "/",
				Mode: int64(info.Mode().Perm()), ModTime: info.ModTime(), Format: tar.FormatPAX,
			})
		}
		return packFile(tw, src, rel, name)
	})
	if err := errors.Join(walkErr, tw.Close(), zw.Close()); err != nil {
		return skipped, fmt.Errorf("transfer: pack %s: %w", srcDir, err)
	}
	return skipped, nil
}

func packFile(tw *tar.Writer, src *os.Root, rel, name string) error {
	f, err := src.Open(rel)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is no longer a regular file", rel)
	}
	if err := tw.WriteHeader(&tar.Header{
		Typeflag: tar.TypeReg, Name: name, Size: info.Size(),
		Mode: int64(info.Mode().Perm()), ModTime: info.ModTime(), Format: tar.FormatPAX,
	}); err != nil {
		return err
	}
	// Exactly the announced size: a file that shrinks meanwhile is an error.
	_, err = io.CopyN(tw, f, info.Size())
	return err
}

// Extract unpacks a tar.zst into dst. Only regular files and directories
// with relative, bounded, non-escaping names are accepted; existing files
// are never replaced; sizes and entry counts are checked against lim before
// anything is written. It stops when ctx ends.
func Extract(ctx context.Context, r io.Reader, dst *os.Root, lim Limits) error {
	zr, err := zstd.NewReader(ctxReader{ctx, r},
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(maxZstdWindow),
		zstd.WithDecoderMaxMemory(maxZstdMemory))
	if err != nil {
		return fmt.Errorf("transfer: zstd: %w", err)
	}
	defer zr.Close()
	x := &extractor{dst: dst, lim: lim, dirs: make(map[string]bool)}
	tr := tar.NewReader(zr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("transfer: read archive: %w", err)
		}
		if err := x.entry(tr, hdr); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
	}
}

type extractor struct {
	dst     *os.Root
	lim     Limits
	written int64
	entries int
	dirs    map[string]bool // directories already created
}

func (x *extractor) spend() error {
	x.entries++
	if x.entries > x.lim.MaxEntries {
		return fmt.Errorf("%w: more than %d entries", ErrUnsafeArchive, x.lim.MaxEntries)
	}
	return nil
}

func (x *extractor) entry(tr *tar.Reader, hdr *tar.Header) error {
	name, err := entryName(hdr.Name)
	if err != nil {
		return err
	}
	switch hdr.Typeflag {
	case tar.TypeXGlobalHeader:
		return nil
	case tar.TypeDir:
		if name == "" {
			return nil
		}
		return x.mkdirAll(name)
	case tar.TypeReg:
		return x.file(tr, hdr, name)
	}
	return fmt.Errorf("%w: %q has disallowed type %q", ErrUnsafeArchive, hdr.Name, hdr.Typeflag)
}

// mkdirAll creates name and its parents, charging each new one as an entry.
func (x *extractor) mkdirAll(name string) error {
	if name == "." || x.dirs[name] {
		return nil
	}
	if parent := path.Dir(name); parent != "." {
		if err := x.mkdirAll(parent); err != nil {
			return err
		}
	}
	if err := x.spend(); err != nil {
		return err
	}
	if err := x.dst.Mkdir(name, downloadsPerm); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%w: mkdir %q: %w", ErrUnsafeArchive, name, err)
	}
	x.dirs[name] = true
	return nil
}

func (x *extractor) file(tr *tar.Reader, hdr *tar.Header, name string) error {
	if name == "" {
		return fmt.Errorf("%w: file entry without a name", ErrUnsafeArchive)
	}
	if hdr.Size < 0 || hdr.Size > x.lim.MaxBytes-x.written {
		return fmt.Errorf("%w: %q would exceed the extraction limit", ErrUnsafeArchive, name)
	}
	if err := x.mkdirAll(path.Dir(name)); err != nil {
		return err
	}
	if err := x.spend(); err != nil {
		return err
	}
	perm := os.FileMode(finalFilePerm)
	if hdr.Mode&0o111 != 0 {
		perm = execPerm
	}
	f, err := x.dst.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return fmt.Errorf("%w: create %q: %w", ErrUnsafeArchive, name, err)
	}
	n, copyErr := io.Copy(f, io.LimitReader(tr, hdr.Size))
	x.written += n
	if err := errors.Join(copyErr, f.Close()); err != nil {
		return fmt.Errorf("transfer: write %q: %w", name, err)
	}
	return nil
}

// entryName validates an archive path: relative, slash-separated, bounded
// in length and depth, no "." / ".." / empty components, no control or
// bidi characters (and, on Windows, nothing Windows cannot represent).
// "" means the archive root.
func entryName(raw string) (string, error) {
	n := strings.TrimSuffix(raw, "/")
	if n == "" || n == "." {
		return "", nil
	}
	if len(n) > maxPathBytes || strings.HasPrefix(n, "/") || strings.Contains(n, `\`) || !fs.ValidPath(n) {
		return "", fmt.Errorf("%w: path %q", ErrUnsafeArchive, raw)
	}
	parts := strings.Split(n, "/")
	if len(parts) > maxPathDepth {
		return "", fmt.Errorf("%w: path %q is nested too deeply", ErrUnsafeArchive, raw)
	}
	for _, part := range parts {
		if len(part) > maxNameBytes || strings.IndexFunc(part, unsafeRune) >= 0 ||
			(runtime.GOOS == "windows" && windowsBadName(part)) {
			return "", fmt.Errorf("%w: path %q", ErrUnsafeArchive, raw)
		}
	}
	return n, nil
}

// ctxReader fails reads once ctx ends, so long hashing and extraction stop
// on cancellation or shutdown.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
