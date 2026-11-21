package crypto

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Cheap Argon2id parameters keep the suite fast; production uses defaults.
var testKDF = WithArgon2Params(1, 8*1024, 1)

func newTestIdentity(t *testing.T) *Identity {
	t.Helper()
	id, err := GenerateIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func assertSameIdentity(t *testing.T, got, want *Identity) {
	t.Helper()
	if got.NoisePrivate != want.NoisePrivate || got.NoisePublic != want.NoisePublic {
		t.Fatal("loaded Noise keys differ from saved keys")
	}
	if !got.SignPrivate.Equal(want.SignPrivate) || !got.SignPublic.Equal(want.SignPublic) {
		t.Fatal("loaded Ed25519 keys differ from saved keys")
	}
}

func TestSaveLoadIdentityRoundTrip(t *testing.T) {
	tests := []struct {
		name       string
		passphrase []byte
	}{
		{"plaintext", nil},
		{"encrypted", []byte("correct horse battery staple")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			path := filepath.Join(t.TempDir(), "keys", "identity.key")
			id := newTestIdentity(t)

			// Act
			if err := SaveIdentity(path, id, tt.passphrase, testKDF); err != nil {
				t.Fatalf("SaveIdentity() error = %v", err)
			}
			got, err := LoadIdentity(path, tt.passphrase)

			// Assert
			if err != nil {
				t.Fatalf("LoadIdentity() error = %v", err)
			}
			assertSameIdentity(t, got, id)
		})
	}
}

func TestSaveIdentityUsesOwnerOnlyPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions are not enforced on Windows")
	}
	path := filepath.Join(t.TempDir(), "identity.key")

	if err := SaveIdentity(path, newTestIdentity(t), nil); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key file mode = %o, want 600", perm)
	}
}

func TestSaveIdentityOverwritesAtomically(t *testing.T) {
	// Arrange
	path := filepath.Join(t.TempDir(), "identity.key")
	first, second := newTestIdentity(t), newTestIdentity(t)
	if err := SaveIdentity(path, first, nil); err != nil {
		t.Fatal(err)
	}

	// Act
	if err := SaveIdentity(path, second, nil); err != nil {
		t.Fatalf("second SaveIdentity() error = %v", err)
	}

	// Assert
	got, err := LoadIdentity(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertSameIdentity(t, got, second)
	entries, _ := os.ReadDir(filepath.Dir(path))
	if len(entries) != 1 {
		t.Fatalf("directory holds %d entries, want only the key file (temp file leaked?)", len(entries))
	}
}

func TestEncryptedKeyFileDoesNotContainPlaintextKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.key")
	id := newTestIdentity(t)

	if err := SaveIdentity(path, id, []byte("pw"), testKDF); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if containsSubslice(raw, id.NoisePrivate[:]) || containsSubslice(raw, id.SignPrivate.Seed()) {
		t.Fatal("encrypted key file contains raw private key bytes")
	}
}

func TestLoadIdentityFailures(t *testing.T) {
	tests := []struct {
		name    string
		save    []byte // passphrase used to save
		load    []byte // passphrase used to load
		mutate  func(t *testing.T, path string)
		wantErr error
	}{
		{name: "wrong passphrase", save: []byte("right"), load: []byte("wrong"), wantErr: ErrWrongPassphrase},
		{name: "missing passphrase", save: []byte("right"), load: nil, wantErr: ErrPassphraseRequired},
		{name: "flipped ciphertext byte", save: []byte("pw"), load: []byte("pw"), mutate: flipLastByte, wantErr: ErrWrongPassphrase},
		{name: "garbage file", load: nil, mutate: writeGarbage, wantErr: ErrCorruptKeyFile},
		{name: "insecure permissions", load: nil, mutate: makeWorldReadable, wantErr: ErrInsecurePermissions},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantErr == ErrInsecurePermissions && runtime.GOOS == "windows" {
				t.Skip("POSIX permissions are not enforced on Windows")
			}
			// Arrange
			path := filepath.Join(t.TempDir(), "identity.key")
			if err := SaveIdentity(path, newTestIdentity(t), tt.save, testKDF); err != nil {
				t.Fatal(err)
			}
			if tt.mutate != nil {
				tt.mutate(t, path)
			}

			// Act
			_, err := LoadIdentity(path, tt.load)

			// Assert
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("LoadIdentity() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestLoadIdentityRejectsHostileKDFParams(t *testing.T) {
	tests := []struct {
		name string
		kdf  kdfParams
	}{
		{"memory bomb", kdfParams{Algo: kdfArgon2id, Time: 1, MemoryKiB: 64 << 20, Threads: 1, Salt: make([]byte, saltSize)}},
		{"time bomb", kdfParams{Algo: kdfArgon2id, Time: 1 << 20, MemoryKiB: 8 * 1024, Threads: 1, Salt: make([]byte, saltSize)}},
		{"zero threads", kdfParams{Algo: kdfArgon2id, Time: 1, MemoryKiB: 8 * 1024, Threads: 0, Salt: make([]byte, saltSize)}},
		{"short salt", kdfParams{Algo: kdfArgon2id, Time: 1, MemoryKiB: 8 * 1024, Threads: 1, Salt: []byte{1}}},
		{"unknown algorithm", kdfParams{Algo: "scrypt"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange: a crafted file that would otherwise make Argon2 burn resources.
			path := filepath.Join(t.TempDir(), "identity.key")
			kf := keyFile{Magic: keyFileMagic, Version: keyFileVersion, KDF: tt.kdf, Nonce: make([]byte, 24), Payload: make([]byte, 80)}
			raw, err := cborEnc.Marshal(kf)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, raw, 0o600); err != nil {
				t.Fatal(err)
			}

			// Act
			_, err = LoadIdentity(path, []byte("pw"))

			// Assert
			if !errors.Is(err, ErrCorruptKeyFile) {
				t.Fatalf("LoadIdentity() error = %v, want ErrCorruptKeyFile", err)
			}
		})
	}
}

func TestLoadIdentityMissingFile(t *testing.T) {
	_, err := LoadIdentity(filepath.Join(t.TempDir(), "absent.key"), nil)

	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadIdentity() error = %v, want os.ErrNotExist", err)
	}
}

func flipLastByte(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0x01
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeGarbage(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("not a key file"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func makeWorldReadable(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
}

func containsSubslice(haystack, needle []byte) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if string(haystack[i:i+len(needle)]) == string(needle) {
			return true
		}
	}
	return false
}
