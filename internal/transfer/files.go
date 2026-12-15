package transfer

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/blake2b"

	"github.com/hamonn/ghostlink/internal/protocol"
)

const (
	// partialDir holds incoming data until it is verified (inside downloads).
	partialDir   = ".ghostlink-partial"
	maxNameBytes = 255
	maxNumbered  = 9999

	downloadsPerm = 0o700
	partialPerm   = 0o700
	partFilePerm  = 0o600
	finalFilePerm = 0o644

	// Extraction limits: a directory may expand to at most bombRatio times
	// its archive size (but at least minExtractBytes), in maxEntries entries.
	bombRatio       = 200
	minExtractBytes = 1 << 30
	maxEntries      = 100_000
)

// ErrBadName reports a peer-supplied file name that cannot be used.
var ErrBadName = errors.New("transfer: unusable file name")

// SafeName reduces a peer-supplied name to a single path element (the
// equivalent of filepath.Base on both / and \ separators) and rejects what
// remains if it is empty, a dot entry, too long, our partial directory, or
// contains control or bidi-override characters.
func SafeName(name string) (string, error) {
	n := path.Base(path.Clean("/" + strings.ReplaceAll(name, `\`, "/")))
	if n == "/" || n == "." || n == ".." || n == partialDir || len(n) > maxNameBytes || !utf8.ValidString(n) {
		return "", fmt.Errorf("%w: %q", ErrBadName, name)
	}
	if strings.IndexFunc(n, unsafeRune) >= 0 {
		return "", fmt.Errorf("%w: %q contains control characters", ErrBadName, name)
	}
	if runtime.GOOS == "windows" && windowsBadName(n) {
		return "", fmt.Errorf("%w: %q is not a valid Windows file name", ErrBadName, name)
	}
	return n, nil
}

// windowsBadName reports names Windows cannot store as given: reserved
// characters (":" would address an NTFS alternate data stream), a trailing
// dot or space (silently stripped), and reserved device names.
func windowsBadName(n string) bool {
	if strings.ContainsAny(n, `<>:"|?*`) || strings.HasSuffix(n, ".") || strings.HasSuffix(n, " ") {
		return true
	}
	stem, _, _ := strings.Cut(n, ".")
	switch strings.ToUpper(strings.TrimSpace(stem)) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	}
	return false
}

func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069)
}

// Downloads is the downloads directory, accessed only through an os.Root so
// no path can resolve outside it (CLAUDE.md invariant 3).
type Downloads struct {
	dir  string
	root *os.Root
}

// OpenDownloads creates (if needed) and opens dir.
func OpenDownloads(dir string) (*Downloads, error) {
	if err := os.MkdirAll(dir, downloadsPerm); err != nil {
		return nil, fmt.Errorf("transfer: create downloads dir: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("transfer: open downloads dir: %w", err)
	}
	if err := root.Mkdir(partialDir, partialPerm); err != nil && !errors.Is(err, fs.ErrExist) {
		_ = root.Close()
		return nil, fmt.Errorf("transfer: create %s: %w", partialDir, err)
	}
	return &Downloads{dir: dir, root: root}, nil
}

// Close releases the directory.
func (d *Downloads) Close() error { return d.root.Close() }

// Dir is the downloads directory's path.
func (d *Downloads) Dir() string { return d.dir }

func partName(id protocol.ID) string {
	return filepath.Join(partialDir, hex.EncodeToString(id[:])+".part")
}

// OpenPart opens (creating if needed) the partial file for id positioned at
// offset. Data past offset is discarded: only synced progress is trusted. If
// less than offset survived on disk, the returned offset is the real size.
func (d *Downloads) OpenPart(id protocol.ID, offset uint64) (*os.File, uint64, error) {
	f, err := d.root.OpenFile(partName(id), os.O_RDWR|os.O_CREATE, partFilePerm)
	if err != nil {
		return nil, 0, fmt.Errorf("transfer: open partial file: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("transfer: stat partial file: %w", err)
	}
	off := min(offset, uint64(fi.Size())) // #nosec G115 -- file sizes are never negative
	if off > math.MaxInt64 {
		_ = f.Close()
		return nil, 0, fmt.Errorf("transfer: offset %d too large", off)
	}
	if err := f.Truncate(int64(off)); err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("transfer: truncate partial file: %w", err)
	}
	if _, err := f.Seek(int64(off), io.SeekStart); err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("transfer: seek partial file: %w", err)
	}
	return f, off, nil
}

// RemovePart deletes id's partial file; a missing file is not an error.
func (d *Downloads) RemovePart(id protocol.ID) error {
	if err := d.root.Remove(partName(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("transfer: remove partial file: %w", err)
	}
	return nil
}

// HashPart returns the BLAKE2b-256 hash and size of id's partial file. It
// stops when ctx ends.
func (d *Downloads) HashPart(ctx context.Context, id protocol.ID) (protocol.Hash, uint64, error) {
	f, err := d.root.Open(partName(id))
	if err != nil {
		return protocol.Hash{}, 0, fmt.Errorf("transfer: open partial file: %w", err)
	}
	defer f.Close()
	return hashReader(ctxReader{ctx, f})
}

// FinalizeFile moves id's verified partial file to name in the downloads
// directory, choosing "name (n).ext" if name is taken. It never overwrites.
func (d *Downloads) FinalizeFile(id protocol.ID, name string) (string, error) {
	final, err := d.reserve(name, func(cand string) error {
		f, err := d.root.OpenFile(cand, os.O_CREATE|os.O_EXCL|os.O_WRONLY, finalFilePerm)
		if err == nil {
			err = f.Close()
		}
		return err
	})
	if err != nil {
		return "", err
	}
	// Replaces the empty placeholder we just reserved.
	if err := d.root.Rename(partName(id), final); err != nil {
		_ = d.root.Remove(final)
		return "", fmt.Errorf("transfer: move file into place: %w", err)
	}
	// The file is in place; a mode we cannot widen is not worth failing over.
	_ = d.root.Chmod(final, finalFilePerm)
	return filepath.Join(d.dir, final), nil
}

// FinalizeDir extracts id's verified tar.zst into a new directory named
// after name (numbered if taken), writing at most maxBytes, then deletes the
// archive. An unsafe archive, or ctx ending, leaves no directory behind (the
// archive is kept in the latter case so the transfer can finish later).
func (d *Downloads) FinalizeDir(ctx context.Context, id protocol.ID, name string, maxBytes int64) (string, error) {
	final, err := d.reserve(name, func(cand string) error { return d.root.Mkdir(cand, downloadsPerm) })
	if err != nil {
		return "", err
	}
	if err := d.extractInto(ctx, id, final, maxBytes); err != nil {
		if rmErr := d.root.RemoveAll(final); rmErr != nil {
			err = errors.Join(err, rmErr)
		}
		return "", err
	}
	if err := d.RemovePart(id); err != nil {
		return "", err
	}
	return filepath.Join(d.dir, final), nil
}

func (d *Downloads) extractInto(ctx context.Context, id protocol.ID, dir string, maxBytes int64) error {
	part, err := d.root.Open(partName(id))
	if err != nil {
		return fmt.Errorf("transfer: open archive: %w", err)
	}
	defer part.Close()
	fi, err := part.Stat()
	if err != nil {
		return fmt.Errorf("transfer: stat archive: %w", err)
	}
	sub, err := d.root.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("transfer: open target dir: %w", err)
	}
	defer sub.Close()
	lim := defaultLimits(fi.Size())
	lim.MaxBytes = min(lim.MaxBytes, maxBytes)
	return Extract(ctx, part, sub, lim)
}

// reserve atomically claims name or the first free "name (n)" using create,
// which must fail with fs.ErrExist when the candidate is taken.
func (d *Downloads) reserve(name string, create func(string) error) (string, error) {
	for i := 0; i <= maxNumbered; i++ {
		cand := name
		if i > 0 {
			cand = numbered(name, i)
		}
		err := create(cand)
		if err == nil {
			return cand, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", fmt.Errorf("transfer: reserve %q: %w", cand, err)
		}
	}
	return "", fmt.Errorf("transfer: no free name for %q", name)
}

// numbered inserts " (n)" before the extension: "a.txt" → "a (1).txt".
func numbered(name string, n int) string {
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	if stem == "" { // a dotfile such as ".env" has no extension
		return fmt.Sprintf("%s (%d)", name, n)
	}
	return fmt.Sprintf("%s (%d)%s", stem, n, ext)
}

func defaultLimits(archiveSize int64) Limits {
	maxBytes := int64(math.MaxInt64)
	if archiveSize < math.MaxInt64/bombRatio {
		maxBytes = max(minExtractBytes, archiveSize*bombRatio)
	}
	return Limits{MaxBytes: maxBytes, MaxEntries: maxEntries}
}

func hashOf(b []byte) protocol.Hash { return protocol.Hash(blake2b.Sum256(b)) }

// hashReader returns the BLAKE2b-256 hash of r's content and its length.
func hashReader(r io.Reader) (protocol.Hash, uint64, error) {
	h, err := blake2b.New256(nil)
	if err != nil {
		return protocol.Hash{}, 0, err
	}
	n, err := io.Copy(h, r)
	if err != nil {
		return protocol.Hash{}, 0, fmt.Errorf("transfer: hash: %w", err)
	}
	return protocol.Hash(h.Sum(nil)), uint64(n), nil // #nosec G115 -- io.Copy never returns a negative count
}
