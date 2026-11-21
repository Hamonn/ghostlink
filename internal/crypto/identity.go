// Package crypto holds GhostLink's cryptographic core: long-term node
// identity, the encrypted key store, the Noise XX handshake bound to the TLS
// channel, short authentication strings and thread-safe transport ciphers.
package crypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"

	"github.com/flynn/noise"
	"github.com/mr-tron/base58"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/curve25519"
)

// KeySize is the size of X25519 keys and Ed25519 seeds in bytes.
const KeySize = 32

// maxNodeIDStringLen bounds Base58 input (32 bytes encode to at most 44 chars)
// so hostile strings cannot trigger quadratic decoding work.
const maxNodeIDStringLen = 64

var (
	ErrInvalidNodeID   = errors.New("crypto: invalid node ID")
	ErrInvalidIdentity = errors.New("crypto: invalid identity")
)

// NodeID is BLAKE2b-256 of a node's static X25519 public key. Its canonical
// text form is Base58.
type NodeID [blake2b.Size256]byte

// NodeIDFromPublicKey derives the NodeID for a static Noise public key.
func NodeIDFromPublicKey(pub [KeySize]byte) NodeID {
	return NodeID(blake2b.Sum256(pub[:]))
}

func (n NodeID) String() string { return base58.Encode(n[:]) }

// ParseNodeID decodes the Base58 text form of a NodeID.
func ParseNodeID(s string) (NodeID, error) {
	if len(s) == 0 || len(s) > maxNodeIDStringLen {
		return NodeID{}, fmt.Errorf("%w: length %d", ErrInvalidNodeID, len(s))
	}
	b, err := base58.Decode(s)
	if err != nil {
		return NodeID{}, fmt.Errorf("%w: %w", ErrInvalidNodeID, err)
	}
	if len(b) != len(NodeID{}) {
		return NodeID{}, fmt.Errorf("%w: decoded %d bytes, want %d", ErrInvalidNodeID, len(b), len(NodeID{}))
	}
	return NodeID(b), nil
}

// Identity is a node's long-term key material: an X25519 static key for
// Noise and an Ed25519 key for signatures.
type Identity struct {
	NoisePrivate [KeySize]byte
	NoisePublic  [KeySize]byte
	SignPrivate  ed25519.PrivateKey
	SignPublic   ed25519.PublicKey
}

// GenerateIdentity creates a fresh identity from entropy (crypto/rand when nil).
// Keys are derived directly from the bytes read, so a fixed reader yields a
// reproducible identity.
func GenerateIdentity(entropy io.Reader) (*Identity, error) {
	if entropy == nil {
		entropy = rand.Reader
	}
	var noiseSeed, signSeed [KeySize]byte
	defer clear(noiseSeed[:])
	defer clear(signSeed[:])

	if _, err := io.ReadFull(entropy, noiseSeed[:]); err != nil {
		return nil, fmt.Errorf("crypto: read X25519 entropy: %w", err)
	}
	if _, err := io.ReadFull(entropy, signSeed[:]); err != nil {
		return nil, fmt.Errorf("crypto: read Ed25519 entropy: %w", err)
	}
	return identityFromSeeds(noiseSeed, signSeed)
}

func identityFromSeeds(noisePriv, signSeed [KeySize]byte) (*Identity, error) {
	pub, err := curve25519.X25519(noisePriv[:], curve25519.Basepoint)
	if err != nil {
		return nil, fmt.Errorf("%w: derive X25519 public key: %w", ErrInvalidIdentity, err)
	}
	signPriv := ed25519.NewKeyFromSeed(signSeed[:])
	return &Identity{
		NoisePrivate: noisePriv,
		NoisePublic:  [KeySize]byte(pub),
		SignPrivate:  signPriv,
		SignPublic:   signPriv.Public().(ed25519.PublicKey),
	}, nil
}

// NodeID returns the identity's NodeID.
func (id *Identity) NodeID() NodeID { return NodeIDFromPublicKey(id.NoisePublic) }

// Validate checks that both public keys correspond to their private keys.
func (id *Identity) Validate() error {
	pub, err := curve25519.X25519(id.NoisePrivate[:], curve25519.Basepoint)
	if err != nil || subtle.ConstantTimeCompare(pub, id.NoisePublic[:]) != 1 {
		return fmt.Errorf("%w: X25519 public key does not match private key", ErrInvalidIdentity)
	}
	if len(id.SignPrivate) != ed25519.PrivateKeySize || len(id.SignPublic) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: malformed Ed25519 key lengths", ErrInvalidIdentity)
	}
	derived := ed25519.NewKeyFromSeed(id.SignPrivate.Seed())
	if !derived.Equal(id.SignPrivate) || !id.SignPublic.Equal(derived.Public()) {
		return fmt.Errorf("%w: Ed25519 public key does not match private key", ErrInvalidIdentity)
	}
	return nil
}

// Wipe zeroes the private key material in place (best effort: the Go runtime
// may have made copies). The identity is unusable afterwards.
func (id *Identity) Wipe() {
	clear(id.NoisePrivate[:])
	clear(id.SignPrivate)
}

// noiseKeypair returns copies, so a concurrent Wipe cannot race with (or
// corrupt) an in-flight handshake.
func (id *Identity) noiseKeypair() noise.DHKey {
	return noise.DHKey{Private: bytes.Clone(id.NoisePrivate[:]), Public: bytes.Clone(id.NoisePublic[:])}
}
