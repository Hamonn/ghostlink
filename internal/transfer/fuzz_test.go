package transfer

import (
	"archive/tar"
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// fuzzArchive builds a tar.zst of entries that try to escape or overrun
// the destination.
func fuzzArchive(f *testing.F, entries ...tar.Header) []byte {
	f.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		f.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for _, h := range entries {
		if err := tw.WriteHeader(&h); err != nil {
			f.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg && h.Size > 0 {
			if _, err := tw.Write(bytes.Repeat([]byte("x"), int(h.Size))); err != nil {
				f.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		f.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		f.Fatal(err)
	}
	return buf.Bytes()
}

func fuzzReg(name string, size int64) tar.Header {
	return tar.Header{Typeflag: tar.TypeReg, Name: name, Size: size, Mode: 0o600}
}

func FuzzExtract(f *testing.F) {
	src := f.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "a", "b"), 0o700); err != nil {
		f.Fatal(err)
	}
	for name, body := range map[string]string{"x.txt": "hello", "a/b/y.txt": "world"} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(body), 0o600); err != nil {
			f.Fatal(err)
		}
	}
	var packed bytes.Buffer
	if _, err := Pack(src, &packed); err != nil {
		f.Fatal(err)
	}
	f.Add(packed.Bytes())
	f.Add([]byte{})
	for _, entries := range [][]tar.Header{
		{fuzzReg("../escape.txt", 3)},
		{fuzzReg("/abs.txt", 3)},
		{fuzzReg("a/../../b.txt", 3)},
		{{Typeflag: tar.TypeDir, Name: "./", Mode: 0o700}, fuzzReg("./ok.txt", 2)},
		{{Typeflag: tar.TypeSymlink, Name: "link", Linkname: "../../etc"}, fuzzReg("link/passwd", 3)},
		{fuzzReg("t.txt", 1), {Typeflag: tar.TypeLink, Name: "hard", Linkname: "t.txt"}},
		{fuzzReg("dup.txt", 1), fuzzReg("dup.txt", 2)},
		{fuzzReg("big.bin", 1<<17)},
		{{Typeflag: tar.TypeChar, Name: "dev", Mode: 0o600}},
	} {
		f.Add(fuzzArchive(f, entries...))
	}

	lim := Limits{MaxBytes: 1 << 16, MaxEntries: 64}
	f.Fuzz(func(t *testing.T, data []byte) {
		base := t.TempDir()
		dir := filepath.Join(base, "dst")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()

		_ = Extract(context.Background(), bytes.NewReader(data), root, lim)

		// Invariant 3: nothing may appear beside the destination.
		if got, err := os.ReadDir(base); err != nil || len(got) != 1 {
			t.Fatalf("extraction escaped the destination: %v, %v", got, err)
		}
		// Whatever the input: only regular files and directories, within limits.
		var total int64
		entries := 0
		err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || path == dir {
				return err
			}
			entries++
			info, err := d.Info()
			if err != nil {
				return err
			}
			switch {
			case info.Mode().IsRegular():
				total += info.Size()
			case !info.IsDir():
				t.Fatalf("extracted a %v: %s", info.Mode().Type(), path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if total > lim.MaxBytes || entries > lim.MaxEntries {
			t.Fatalf("extracted %d bytes in %d entries; limits %+v", total, entries, lim)
		}
	})
}
