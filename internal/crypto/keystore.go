package crypto

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	keyFileMagic             = "GLKS"
	keyFileVersion     uint8 = 1
	kdfNone                  = "none"
	kdfArgon2id              = "argon2id"
	saltSize                 = 16
	maxKeyFileSize           = 64 << 10
	keyFilePerm              = 0o600
	keyDirPerm               = 0o700
	tempKeyFilePattern       = ".ghostlink-key-*.tmp"

	defaultArgonTime    = 3
	defaultArgonMemKiB  = 64 * 1024 // 64 MiB
	defaultArgonThreads = 4

	// Bounds applied to parameters read from disk, so a planted key file
	// cannot make LoadIdentity allocate gigabytes or spin for minutes.
	minArgonMemKiB  = 8 * 1024
	maxArgonMemKiB  = 1024 * 1024 // 1 GiB
	maxArgonTime    = 16
	maxArgonThreads = 64
)

var (
	ErrWrongPassphrase     = errors.New("crypto: wrong passphrase or corrupted key file")
	ErrPassphraseRequired  = errors.New("crypto: key file is encrypted, passphrase required")
	ErrCorruptKeyFile      = errors.New("crypto: corrupt key file")
	ErrInsecurePermissions = errors.New("crypto: key file is accessible by group or others (want 0600)")
	ErrNotEncrypted        = errors.New("crypto: passphrase given but key file is not encrypted")
)

type kdfParams struct {
	Algo      string `cbor:"1,keyasint"`
	Time      uint32 `cbor:"2,keyasint,omitempty"`
	MemoryKiB uint32 `cbor:"3,keyasint,omitempty"`
	Threads   uint8  `cbor:"4,keyasint,omitempty"`
	Salt      []byte `cbor:"5,keyasint,omitempty"`
}

// keyFile is the on-disk container. Everything except Payload is bound to the
// ciphertext as AEAD associated data.
type keyFile struct {
	Magic   string    `cbor:"1,keyasint"`
	Version uint8     `cbor:"2,keyasint"`
	KDF     kdfParams `cbor:"3,keyasint"`
	Nonce   []byte    `cbor:"4,keyasint,omitempty"`
	Payload []byte    `cbor:"5,keyasint"`
}

// keyMaterial is the secret payload; public keys are re-derived on load.
type keyMaterial struct {
	NoisePrivate []byte `cbor:"1,keyasint"`
	SignSeed     []byte `cbor:"2,keyasint"`
}

// KeystoreOption tunes SaveIdentity.
type KeystoreOption func(*kdfParams)

// WithArgon2Params overrides the Argon2id cost parameters used for encryption.
func WithArgon2Params(time, memoryKiB uint32, threads uint8) KeystoreOption {
	return func(p *kdfParams) {
		p.Time, p.MemoryKiB, p.Threads = time, memoryKiB, threads
	}
}

func (p kdfParams) validate() error {
	switch p.Algo {
	case kdfNone:
		return nil
	case kdfArgon2id:
	default:
		return fmt.Errorf("unknown KDF %q", p.Algo)
	}
	switch {
	case p.Time < 1 || p.Time > maxArgonTime:
		return fmt.Errorf("argon2 time %d outside [1,%d]", p.Time, maxArgonTime)
	case p.MemoryKiB < minArgonMemKiB || p.MemoryKiB > maxArgonMemKiB:
		return fmt.Errorf("argon2 memory %d KiB outside [%d,%d]", p.MemoryKiB, minArgonMemKiB, maxArgonMemKiB)
	case p.Threads < 1 || p.Threads > maxArgonThreads:
		return fmt.Errorf("argon2 threads %d outside [1,%d]", p.Threads, maxArgonThreads)
	case len(p.Salt) != saltSize:
		return fmt.Errorf("salt is %d bytes, want %d", len(p.Salt), saltSize)
	}
	return nil
}

func (kf keyFile) validate() error {
	if kf.Magic != keyFileMagic || kf.Version != keyFileVersion {
		return fmt.Errorf("unrecognised header %q v%d", kf.Magic, kf.Version)
	}
	if err := kf.KDF.validate(); err != nil {
		return err
	}
	wantNonce := 0
	if kf.KDF.Algo == kdfArgon2id {
		wantNonce = chacha20poly1305.NonceSizeX
	}
	if len(kf.Nonce) != wantNonce {
		return fmt.Errorf("nonce is %d bytes, want %d", len(kf.Nonce), wantNonce)
	}
	return nil
}

// associatedData authenticates every header field of the container.
func (kf keyFile) associatedData() ([]byte, error) {
	kf.Payload = nil
	return cborEnc.Marshal(kf)
}

func newAEAD(passphrase []byte, p kdfParams) (cipher.AEAD, error) {
	key := argon2.IDKey(passphrase, p.Salt, p.Time, p.MemoryKiB, p.Threads, chacha20poly1305.KeySize)
	defer clear(key)
	return chacha20poly1305.NewX(key)
}

// SaveIdentity writes id to path with 0600 permissions, atomically replacing
// any existing file. A non-empty passphrase encrypts the keys with
// Argon2id + XChaCha20-Poly1305; an empty one stores them unencrypted.
func SaveIdentity(path string, id *Identity, passphrase []byte, opts ...KeystoreOption) error {
	if id == nil {
		return fmt.Errorf("%w: nil identity", ErrInvalidIdentity)
	}
	if err := id.Validate(); err != nil {
		return err
	}
	kf, err := sealIdentity(id, passphrase, opts)
	if err != nil {
		return err
	}
	defer clear(kf.Payload) // plaintext keys when unencrypted
	raw, err := cborEnc.Marshal(kf)
	if err != nil {
		return fmt.Errorf("crypto: encode key file: %w", err)
	}
	defer clear(raw)
	if err := writeFileAtomic(path, raw); err != nil {
		return fmt.Errorf("crypto: save identity: %w", err)
	}
	return nil
}

func sealIdentity(id *Identity, passphrase []byte, opts []KeystoreOption) (keyFile, error) {
	seed := id.SignPrivate.Seed()
	defer clear(seed)
	plain, err := cborEnc.Marshal(keyMaterial{NoisePrivate: id.NoisePrivate[:], SignSeed: seed})
	if err != nil {
		return keyFile{}, fmt.Errorf("crypto: encode key material: %w", err)
	}
	defer clear(plain)

	kf := keyFile{Magic: keyFileMagic, Version: keyFileVersion}
	if len(passphrase) == 0 {
		kf.KDF = kdfParams{Algo: kdfNone}
		kf.Payload = bytes.Clone(plain)
		return kf, nil
	}

	kf.KDF = kdfParams{Algo: kdfArgon2id, Time: defaultArgonTime, MemoryKiB: defaultArgonMemKiB, Threads: defaultArgonThreads}
	for _, opt := range opts {
		opt(&kf.KDF)
	}
	kf.KDF.Salt = make([]byte, saltSize)
	kf.Nonce = make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, kf.KDF.Salt); err != nil {
		return keyFile{}, fmt.Errorf("crypto: generate salt: %w", err)
	}
	if _, err := io.ReadFull(rand.Reader, kf.Nonce); err != nil {
		return keyFile{}, fmt.Errorf("crypto: generate nonce: %w", err)
	}
	if err := kf.validate(); err != nil {
		return keyFile{}, fmt.Errorf("crypto: invalid keystore options: %w", err)
	}

	aead, err := newAEAD(passphrase, kf.KDF)
	if err != nil {
		return keyFile{}, fmt.Errorf("crypto: init cipher: %w", err)
	}
	ad, err := kf.associatedData()
	if err != nil {
		return keyFile{}, fmt.Errorf("crypto: encode key file header: %w", err)
	}
	kf.Payload = aead.Seal(nil, kf.Nonce, plain, ad)
	return kf, nil
}

// LoadIdentity reads an identity written by SaveIdentity. On POSIX systems a
// file readable or writable by group/others is refused.
func LoadIdentity(path string, passphrase []byte) (*Identity, error) {
	raw, err := readKeyFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(raw) // holds plaintext keys when unencrypted
	var kf keyFile
	if err := cborDec.Unmarshal(raw, &kf); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorruptKeyFile, err)
	}
	if err := kf.validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorruptKeyFile, err)
	}

	plain, err := openPayload(kf, passphrase)
	if err != nil {
		return nil, err
	}
	defer clear(plain)

	var km keyMaterial
	if err := cborDec.Unmarshal(plain, &km); err != nil {
		return nil, fmt.Errorf("%w: key material: %w", ErrCorruptKeyFile, err)
	}
	defer clear(km.NoisePrivate)
	defer clear(km.SignSeed)
	if len(km.NoisePrivate) != KeySize || len(km.SignSeed) != KeySize {
		return nil, fmt.Errorf("%w: key material has wrong lengths", ErrCorruptKeyFile)
	}
	return identityFromSeeds([KeySize]byte(km.NoisePrivate), [KeySize]byte(km.SignSeed))
}

func openPayload(kf keyFile, passphrase []byte) ([]byte, error) {
	if kf.KDF.Algo == kdfNone {
		if len(passphrase) != 0 {
			// The caller expects encryption; refuse a plaintext/downgraded file.
			return nil, ErrNotEncrypted
		}
		return bytes.Clone(kf.Payload), nil
	}
	if len(passphrase) == 0 {
		return nil, ErrPassphraseRequired
	}
	aead, err := newAEAD(passphrase, kf.KDF)
	if err != nil {
		return nil, fmt.Errorf("crypto: init cipher: %w", err)
	}
	ad, err := kf.associatedData()
	if err != nil {
		return nil, fmt.Errorf("crypto: encode key file header: %w", err)
	}
	plain, err := aead.Open(nil, kf.Nonce, kf.Payload, ad)
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	return plain, nil
}

func readKeyFile(path string) ([]byte, error) {
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("crypto: open key file: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("crypto: stat key file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: not a regular file", ErrCorruptKeyFile)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: mode %o", ErrInsecurePermissions, info.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("crypto: read key file: %w", err)
	}
	if len(raw) > maxKeyFileSize {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrCorruptKeyFile, maxKeyFileSize)
	}
	return raw, nil
}

// writeFileAtomic writes data to a 0600 temp file in the target directory,
// fsyncs it and renames it over path, so readers never see a partial file.
func writeFileAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, keyDirPerm); err != nil {
		return fmt.Errorf("create key directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, tempKeyFilePattern)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(keyFilePerm); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace key file: %w", err)
	}
	syncDir(dir)
	return nil
}

// syncDir persists the rename on POSIX filesystems. Directory fsync is not
// supported everywhere (e.g. Windows), so failures are deliberately ignored:
// the file itself is already durable.
func syncDir(dir string) {
	d, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}
