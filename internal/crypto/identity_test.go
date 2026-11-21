package crypto

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/mr-tron/base58"
	"golang.org/x/crypto/blake2b"
)

func fixedEntropy(seed byte) *bytes.Reader {
	return bytes.NewReader(bytes.Repeat([]byte{seed}, 2*KeySize))
}

func TestGenerateIdentityProducesValidKeyPairs(t *testing.T) {
	// Act
	id, err := GenerateIdentity(nil)

	// Assert
	if err != nil {
		t.Fatalf("GenerateIdentity() error = %v", err)
	}
	if err := id.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	msg := []byte("ghostlink")
	if !ed25519.Verify(id.SignPublic, msg, ed25519.Sign(id.SignPrivate, msg)) {
		t.Fatal("Ed25519 signature produced by the identity does not verify")
	}
}

func TestGenerateIdentityIsDeterministicForFixedEntropy(t *testing.T) {
	a, errA := GenerateIdentity(fixedEntropy(7))
	b, errB := GenerateIdentity(fixedEntropy(7))
	c, errC := GenerateIdentity(fixedEntropy(8))

	if errA != nil || errB != nil || errC != nil {
		t.Fatalf("GenerateIdentity() errors: %v %v %v", errA, errB, errC)
	}
	if a.NoisePublic != b.NoisePublic || !a.SignPublic.Equal(b.SignPublic) {
		t.Fatal("same entropy produced different identities")
	}
	if a.NoisePublic == c.NoisePublic {
		t.Fatal("different entropy produced the same Noise key")
	}
}

func TestGenerateIdentityFailsOnShortEntropy(t *testing.T) {
	_, err := GenerateIdentity(bytes.NewReader(make([]byte, 10)))

	if err == nil {
		t.Fatal("GenerateIdentity() succeeded with 10 bytes of entropy")
	}
}

func TestGenerateIdentityProducesDistinctKeys(t *testing.T) {
	a, _ := GenerateIdentity(nil)
	b, _ := GenerateIdentity(nil)

	if a.NoisePublic == b.NoisePublic {
		t.Fatal("two random identities share a Noise public key")
	}
}

func TestNodeIDIsBase58OfBlake2bOfStaticKey(t *testing.T) {
	// Arrange
	id, err := GenerateIdentity(fixedEntropy(1))
	if err != nil {
		t.Fatal(err)
	}
	sum := blake2b.Sum256(id.NoisePublic[:])

	// Act
	got := id.NodeID()

	// Assert
	if got.String() != base58.Encode(sum[:]) {
		t.Fatalf("NodeID() = %s, want %s", got, base58.Encode(sum[:]))
	}
	if NodeIDFromPublicKey(id.NoisePublic) != got {
		t.Fatal("NodeIDFromPublicKey disagrees with Identity.NodeID")
	}
}

func TestParseNodeIDRoundTrip(t *testing.T) {
	id, _ := GenerateIdentity(nil)
	want := id.NodeID()

	got, err := ParseNodeID(want.String())

	if err != nil {
		t.Fatalf("ParseNodeID() error = %v", err)
	}
	if got != want {
		t.Fatalf("ParseNodeID() = %s, want %s", got, want)
	}
}

func TestParseNodeIDRejectsInvalid(t *testing.T) {
	tests := []struct{ name, in string }{
		{"empty", ""},
		{"bad alphabet", "0OIl"},
		{"wrong length", base58.Encode([]byte{1, 2, 3})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseNodeID(tt.in)

			if !errors.Is(err, ErrInvalidNodeID) {
				t.Fatalf("ParseNodeID(%q) error = %v, want ErrInvalidNodeID", tt.in, err)
			}
		})
	}
}

func TestValidateDetectsMismatchedKeys(t *testing.T) {
	// Arrange
	id, _ := GenerateIdentity(nil)
	broken := *id
	broken.NoisePublic[0] ^= 0xff

	// Act
	err := broken.Validate()

	// Assert
	if !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("Validate() error = %v, want ErrInvalidIdentity", err)
	}
}

func TestWipeZeroesPrivateKeys(t *testing.T) {
	id, _ := GenerateIdentity(nil)

	id.Wipe()

	if id.NoisePrivate != [KeySize]byte{} {
		t.Fatal("Wipe() left Noise private key material")
	}
	if !bytes.Equal(id.SignPrivate, make([]byte, ed25519.PrivateKeySize)) {
		t.Fatal("Wipe() left Ed25519 private key material")
	}
}
