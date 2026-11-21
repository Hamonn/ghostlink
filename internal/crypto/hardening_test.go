package crypto

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

func TestZeroValueSessionReturnsErrorInsteadOfPanicking(t *testing.T) {
	var s Session

	if _, err := s.Encrypt(nil, []byte("x")); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Encrypt() error = %v, want ErrSessionClosed", err)
	}
	if _, err := s.Decrypt(nil, make([]byte, 32)); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Decrypt() error = %v, want ErrSessionClosed", err)
	}
}

func TestSessionCloseDisablesCiphersAndWipesHash(t *testing.T) {
	// Arrange
	prologue := randomPrologue(t)
	_, _, ir, rr := runPair(t, context.Background(), prologue, prologue)
	if ir.err != nil || rr.err != nil {
		t.Fatalf("handshake errors: %v / %v", ir.err, rr.err)
	}

	// Act
	ir.sess.Close()

	// Assert
	if _, err := ir.sess.Encrypt(nil, []byte("x")); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Encrypt() after Close error = %v, want ErrSessionClosed", err)
	}
	if _, err := ir.sess.Decrypt(nil, make([]byte, 32)); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Decrypt() after Close error = %v, want ErrSessionClosed", err)
	}
	if len(ir.sess.HandshakeHash()) != 0 {
		t.Fatal("HandshakeHash survives Close")
	}
	ir.sess.Close() // idempotent
}

func TestLoadIdentityRejectsPassphraseForUnencryptedFile(t *testing.T) {
	// A user who supplies a passphrase believes the key is encrypted; a
	// plaintext (or downgraded) file must not load silently.
	path := filepath.Join(t.TempDir(), "identity.key")
	if err := SaveIdentity(path, newTestIdentity(t), nil); err != nil {
		t.Fatal(err)
	}

	_, err := LoadIdentity(path, []byte("secret"))

	if !errors.Is(err, ErrNotEncrypted) {
		t.Fatalf("LoadIdentity() error = %v, want ErrNotEncrypted", err)
	}
}

func TestNoiseKeypairDoesNotAliasIdentity(t *testing.T) {
	id := newTestIdentity(t)

	kp := id.noiseKeypair()
	kp.Private[0] ^= 0xff

	if err := id.Validate(); err != nil {
		t.Fatal("mutating the handshake keypair changed the identity")
	}
}
