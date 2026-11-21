package crypto

import (
	"bytes"
	"errors"
	"fmt"
	"sync"

	"github.com/flynn/noise"
)

// aeadTagSize is the ChaCha20-Poly1305 authentication tag length.
const aeadTagSize = 16

// MaxPlaintextSize is the largest plaintext that fits in one Noise transport
// message (65535 bytes including the tag). Larger payloads must be chunked.
const MaxPlaintextSize = noise.MaxMsgLen - aeadTagSize

var (
	ErrNonceExhausted  = errors.New("crypto: cipher nonce exhausted, a new handshake is required")
	ErrMessageTooLarge = errors.New("crypto: message exceeds Noise size limit")
	ErrDecryptFailed   = errors.New("crypto: message authentication failed")
	ErrSessionClosed   = errors.New("crypto: session is closed or was never established")
)

// SecureCipher is a mutex-guarded noise.CipherState. Once the nonce space is
// exhausted it refuses every further operation; it never wraps around.
type SecureCipher struct {
	mu sync.Mutex
	cs *noise.CipherState
}

func newSecureCipher(cs *noise.CipherState) *SecureCipher {
	return &SecureCipher{cs: cs}
}

// Encrypt seals plaintext under the next nonce.
func (c *SecureCipher) Encrypt(ad, plaintext []byte) ([]byte, error) {
	if len(plaintext) > MaxPlaintextSize {
		return nil, fmt.Errorf("%w: %d bytes plaintext", ErrMessageTooLarge, len(plaintext))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.usable(); err != nil {
		return nil, err
	}
	out, err := c.cs.Encrypt(nil, ad, plaintext)
	if errors.Is(err, noise.ErrMaxNonce) {
		return nil, ErrNonceExhausted
	}
	if err != nil {
		return nil, fmt.Errorf("crypto: encrypt: %w", err)
	}
	return out, nil
}

// Decrypt opens ciphertext under the next nonce. A failed authentication does
// not consume the nonce.
func (c *SecureCipher) Decrypt(ad, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) > noise.MaxMsgLen {
		return nil, fmt.Errorf("%w: %d bytes ciphertext", ErrMessageTooLarge, len(ciphertext))
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.usable(); err != nil {
		return nil, err
	}
	out, err := c.cs.Decrypt(nil, ad, ciphertext)
	if errors.Is(err, noise.ErrMaxNonce) {
		return nil, ErrNonceExhausted
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDecryptFailed, err)
	}
	return out, nil
}

// usable must be called with c.mu held.
func (c *SecureCipher) usable() error {
	if c.cs == nil {
		return ErrSessionClosed
	}
	if c.cs.Nonce() > noise.MaxNonce {
		return ErrNonceExhausted
	}
	return nil
}

// Nonce returns the next nonce value, e.g. to decide when to re-handshake.
// It returns 0 for a closed cipher.
func (c *SecureCipher) Nonce() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cs == nil {
		return 0
	}
	return c.cs.Nonce()
}

// close drops the cipher state. flynn/noise offers no way to zero the key
// inside a CipherState, so releasing the only reference is the best we can do.
func (c *SecureCipher) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cs = nil
}

// Session is the result of a completed handshake: a pair of transport
// ciphers plus the data needed to authenticate the peer.
//
// Ordering: nonces are assigned inside Encrypt, and the receiver accepts
// strictly sequential nonces. Callers that encrypt from several goroutines
// must make "Encrypt + write to the wire" one atomic step (a single writer
// goroutine or one lock around both), or a reordered frame will fail
// authentication and wedge the session.
type Session struct {
	mu            sync.Mutex
	send          *SecureCipher
	recv          *SecureCipher
	handshakeHash []byte
	peerStatic    [KeySize]byte
}

// Encrypt seals a message for the peer.
func (s *Session) Encrypt(ad, plaintext []byte) ([]byte, error) {
	if s.send == nil {
		return nil, ErrSessionClosed
	}
	return s.send.Encrypt(ad, plaintext)
}

// Decrypt opens a message from the peer.
func (s *Session) Decrypt(ad, ciphertext []byte) ([]byte, error) {
	if s.recv == nil {
		return nil, ErrSessionClosed
	}
	return s.recv.Decrypt(ad, ciphertext)
}

// Close disables both ciphers and wipes the handshake hash. It is idempotent
// and safe to call concurrently with Encrypt/Decrypt, which then fail with
// ErrSessionClosed.
func (s *Session) Close() {
	if s.send != nil {
		s.send.close()
	}
	if s.recv != nil {
		s.recv.close()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.handshakeHash)
	s.handshakeHash = nil
}

// HandshakeHash returns a copy of the final Noise handshake hash h (empty
// after Close).
func (s *Session) HandshakeHash() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.handshakeHash)
}

// PeerStatic returns the peer's authenticated static X25519 public key.
func (s *Session) PeerStatic() [KeySize]byte { return s.peerStatic }

// PeerNodeID returns the NodeID of the peer's static key.
func (s *Session) PeerNodeID() NodeID { return NodeIDFromPublicKey(s.peerStatic) }

// SAS returns the short authentication string for out-of-band verification.
func (s *Session) SAS() SAS { return DeriveSAS(s.HandshakeHash()) }
