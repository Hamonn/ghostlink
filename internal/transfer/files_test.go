package transfer

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/hamonn/ghostlink/internal/protocol"
)

func TestSafeName(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{in: "report.pdf", want: "report.pdf"},
		{in: "Фото 2026.jpg", want: "Фото 2026.jpg"},
		{in: ".bashrc", want: ".bashrc"},
		{in: "../../etc/passwd", want: "passwd"},
		{in: "/abs/path/file.txt", want: "file.txt"},
		{in: `..\..\windows\evil.dll`, want: "evil.dll"},
		{in: "dir/", want: "dir"},
		{in: "", wantErr: true},
		{in: ".", wantErr: true},
		{in: "..", wantErr: true},
		{in: "/", wantErr: true},
		{in: "a\x00b", wantErr: true},
		{in: "line\nbreak", wantErr: true},
		{in: "esc\x1b[2J", wantErr: true},
		{in: partialDir, wantErr: true},
		{in: strings.Repeat("x", maxNameBytes+1), wantErr: true},
	}
	for _, tt := range tests {
		got, err := SafeName(tt.in)
		if tt.wantErr {
			if !errors.Is(err, ErrBadName) {
				t.Errorf("SafeName(%q) = %q, %v; want ErrBadName", tt.in, got, err)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("SafeName(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
		}
	}
}

func openDownloads(t *testing.T) (*Downloads, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "dl")
	d, err := OpenDownloads(dir)
	if err != nil {
		t.Fatalf("OpenDownloads() error = %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d, dir
}

func TestPartResumesFromSavedOffsetAndDropsUnsyncedTail(t *testing.T) {
	d, _ := openDownloads(t)
	id := protocol.ID{1}

	f, off, err := d.OpenPart(id, 0)
	if err != nil || off != 0 {
		t.Fatalf("OpenPart(new) = %d, %v", off, err)
	}
	if _, err := f.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	f, off, err = d.OpenPart(id, 4)
	if err != nil || off != 4 {
		t.Fatalf("OpenPart(4) = %d, %v; want 4", off, err)
	}
	if _, err := f.Write([]byte("XY")); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	hash, size, err := d.HashPart(context.Background(), id)
	if err != nil || size != 6 || hash != hashOf([]byte("0123XY")) {
		t.Fatalf("HashPart() = %x, %d, %v", hash, size, err)
	}

	// A saved offset beyond what survived on disk falls back to the real size.
	f, off, err = d.OpenPart(id, 100)
	if err != nil || off != 6 {
		t.Fatalf("OpenPart(100) = %d, %v; want 6", off, err)
	}
	_ = f.Close()

	if err := d.RemovePart(id); err != nil {
		t.Fatal(err)
	}
	if err := d.RemovePart(id); err != nil {
		t.Fatalf("RemovePart(missing) error = %v, want nil", err)
	}
}

func TestFinalizeFileNeverOverwrites(t *testing.T) {
	d, dir := openDownloads(t)
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"notes (1).txt", "notes (2).txt"} {
		id := protocol.ID{byte(i + 1)}
		writePart(t, d, id, "theirs")

		got, err := d.FinalizeFile(id, "notes.txt")

		if err != nil || got != filepath.Join(dir, want) {
			t.Fatalf("FinalizeFile() = %q, %v; want %q", got, err, want)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "notes.txt")); string(b) != "mine" {
		t.Errorf("existing file overwritten: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "notes (1).txt")); string(b) != "theirs" {
		t.Errorf("finalized content = %q", b)
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, partialDir)); len(entries) != 0 {
		t.Errorf("partial files left behind: %v", entries)
	}
}

func TestNumberedNames(t *testing.T) {
	tests := []struct {
		name string
		n    int
		want string
	}{
		{"archive.tar.gz", 1, "archive.tar (1).gz"},
		{"README", 2, "README (2)"},
		{".env", 1, ".env (1)"},
	}
	for _, tt := range tests {
		if got := numbered(tt.name, tt.n); got != tt.want {
			t.Errorf("numbered(%q, %d) = %q, want %q", tt.name, tt.n, got, tt.want)
		}
	}
}

func writePart(t *testing.T, d *Downloads, id protocol.ID, content string) {
	t.Helper()
	f, _, err := d.OpenPart(id, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// makeTree builds a sample directory to pack.
func makeTree(t *testing.T) string {
	t.Helper()
	src := filepath.Join(t.TempDir(), "project")
	for path, content := range map[string]string{
		"README.md":        "hello",
		"src/main.go":      "package main",
		"src/deep/x/y.txt": strings.Repeat("y", 100_000),
		"bin/run.sh":       "#!/bin/sh\necho hi\n",
	} {
		p := filepath.Join(src, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(src, "bin", "run.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(src, "really-empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink("/etc/passwd", filepath.Join(src, "link-to-passwd")); err != nil {
			t.Fatal(err)
		}
	}
	return src
}

func TestPackAndExtractRoundTrip(t *testing.T) {
	src := makeTree(t)
	var archive bytes.Buffer

	skipped, err := Pack(src, &archive)
	if err != nil {
		t.Fatalf("Pack() error = %v", err)
	}
	if runtime.GOOS != "windows" && skipped != 1 {
		t.Errorf("Pack() skipped %d entries, want 1 (the symlink)", skipped)
	}

	dst := t.TempDir()
	root, err := os.OpenRoot(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := Extract(context.Background(), bytes.NewReader(archive.Bytes()), root, defaultLimits(int64(archive.Len()))); err != nil {
		t.Fatalf("Extract() error = %v", err)
	}

	for path, want := range map[string]string{
		"README.md":        "hello",
		"src/main.go":      "package main",
		"src/deep/x/y.txt": strings.Repeat("y", 100_000),
	} {
		got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(path)))
		if err != nil || string(got) != want {
			t.Errorf("%s: %d bytes, %v", path, len(got), err)
		}
	}
	if fi, err := os.Stat(filepath.Join(dst, "really-empty")); err != nil || !fi.IsDir() {
		t.Errorf("empty directory not recreated: %v", err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(filepath.Join(dst, "bin", "run.sh")); err != nil || fi.Mode().Perm()&0o100 == 0 {
			t.Errorf("executable bit lost: %v", err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dst, "link-to-passwd")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("symlink was transferred: %v", err)
	}
}

type entry struct {
	hdr  tar.Header
	body string
}

func hostileArchive(t *testing.T, entries []entry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		h := e.hdr
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if e.body != "" {
			if _, err := io.WriteString(tw, e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func reg(name, body string) entry {
	return entry{hdr: tar.Header{Name: name, Typeflag: tar.TypeReg}, body: body}
}

func TestExtractRejectsHostileArchives(t *testing.T) {
	many := make([]entry, 0, 6)
	for i := range 6 {
		many = append(many, reg("f"+string(rune('a'+i)), "x"))
	}
	loose := Limits{MaxBytes: 1 << 20, MaxEntries: 10}
	tests := []struct {
		name    string
		entries []entry
		limits  Limits
	}{
		{"parent traversal", []entry{reg("../evil.txt", "x")}, loose},
		{"nested traversal", []entry{reg("a/../../evil.txt", "x")}, loose},
		{"absolute path", []entry{reg("/tmp/evil.txt", "x")}, loose},
		{"symlink", []entry{{hdr: tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}}}, loose},
		{"hardlink", []entry{reg("a", "x"), {hdr: tar.Header{Name: "b", Typeflag: tar.TypeLink, Linkname: "a"}}}, loose},
		{"device", []entry{{hdr: tar.Header{Name: "null", Typeflag: tar.TypeChar}}}, loose},
		{"duplicate file", []entry{reg("a", "1"), reg("a", "2")}, loose},
		{"too many entries", many, Limits{MaxBytes: 1 << 20, MaxEntries: 5}},
		{"decompression bomb", []entry{reg("zeros", strings.Repeat("\x00", 1<<20))}, Limits{MaxBytes: 1 << 16, MaxEntries: 10}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			outer := t.TempDir()
			dst := filepath.Join(outer, "dst")
			if err := os.Mkdir(dst, 0o755); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(dst)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()

			err = Extract(context.Background(), bytes.NewReader(hostileArchive(t, tt.entries)), root, tt.limits)

			if !errors.Is(err, ErrUnsafeArchive) {
				t.Fatalf("Extract() error = %v, want ErrUnsafeArchive", err)
			}
			if _, err := os.Lstat(filepath.Join(outer, "evil.txt")); err == nil {
				t.Fatal("file written outside the destination")
			}
		})
	}
}

func TestExtractRejectsGarbage(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	if err := Extract(context.Background(), strings.NewReader("not an archive"), root, Limits{MaxBytes: 1 << 20, MaxEntries: 10}); err == nil {
		t.Fatal("Extract(garbage) succeeded")
	}
}

func TestFinalizeDirExtractsIntoUniqueDirectory(t *testing.T) {
	d, dir := openDownloads(t)
	if err := os.Mkdir(filepath.Join(dir, "project"), 0o755); err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	if _, err := Pack(makeTree(t), &archive); err != nil {
		t.Fatal(err)
	}
	id := protocol.ID{7}
	writePart(t, d, id, archive.String())

	got, err := d.FinalizeDir(context.Background(), id, "project", 1<<40)

	if err != nil || got != filepath.Join(dir, "project (1)") {
		t.Fatalf("FinalizeDir() = %q, %v", got, err)
	}
	if b, err := os.ReadFile(filepath.Join(got, "README.md")); err != nil || string(b) != "hello" {
		t.Fatalf("extracted README = %q, %v", b, err)
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, partialDir)); len(entries) != 0 {
		t.Errorf("archive part left behind: %v", entries)
	}
}

func TestFinalizeDirCleansUpAfterUnsafeArchive(t *testing.T) {
	d, dir := openDownloads(t)
	id := protocol.ID{8}
	writePart(t, d, id, string(hostileArchive(t, []entry{reg("ok.txt", "fine"), reg("../evil", "x")})))

	_, err := d.FinalizeDir(context.Background(), id, "bad", 1<<40)

	if !errors.Is(err, ErrUnsafeArchive) {
		t.Fatalf("FinalizeDir() error = %v, want ErrUnsafeArchive", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "bad")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("partially extracted directory kept: %v", err)
	}
}
