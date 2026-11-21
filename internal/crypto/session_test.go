package crypto

import (
	"errors"
	"sync"
	"testing"

	"github.com/flynn/noise"
)

// newCipherPair returns two SecureCiphers sharing a key, as after Split().
func newCipherPair(t *testing.T) (*SecureCipher, *SecureCipher) {
	t.Helper()
	var k [32]byte
	k[0] = 0x42
	return newSecureCipher(noise.UnsafeNewCipherState(cipherSuite, k, 0)),
		newSecureCipher(noise.UnsafeNewCipherState(cipherSuite, k, 0))
}

func TestSecureCipherRoundTrip(t *testing.T) {
	enc, dec := newCipherPair(t)

	ct, err := enc.Encrypt(nil, []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := dec.Decrypt(nil, ct)

	if err != nil || string(pt) != "secret" {
		t.Fatalf("Decrypt() = %q, %v", pt, err)
	}
	if enc.Nonce() != 1 || dec.Nonce() != 1 {
		t.Fatalf("nonces = %d/%d, want 1/1", enc.Nonce(), dec.Nonce())
	}
}

func TestSecureCipherRefusesExhaustedNonce(t *testing.T) {
	tests := []struct {
		name   string
		nonce  uint64
		allows int // operations that must still succeed before exhaustion
	}{
		{"last usable nonce", noise.MaxNonce, 1},
		{"reserved nonce 2^64-1", noise.MaxNonce + 1, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			enc, _ := newCipherPair(t)
			enc.cs.SetNonce(tt.nonce)

			// Act
			for i := range tt.allows {
				if _, err := enc.Encrypt(nil, []byte("x")); err != nil {
					t.Fatalf("Encrypt() #%d error = %v", i, err)
				}
			}
			_, err := enc.Encrypt(nil, []byte("x"))

			// Assert
			if !errors.Is(err, ErrNonceExhausted) {
				t.Fatalf("Encrypt() error = %v, want ErrNonceExhausted", err)
			}
			if _, err := enc.Encrypt(nil, []byte("x")); !errors.Is(err, ErrNonceExhausted) {
				t.Fatal("cipher recovered after nonce exhaustion; it must stay dead")
			}
		})
	}
}

func TestSecureCipherDecryptRefusesExhaustedNonce(t *testing.T) {
	_, dec := newCipherPair(t)
	dec.cs.SetNonce(noise.MaxNonce + 1)

	_, err := dec.Decrypt(nil, make([]byte, 32))

	if !errors.Is(err, ErrNonceExhausted) {
		t.Fatalf("Decrypt() error = %v, want ErrNonceExhausted", err)
	}
}

func TestSecureCipherEnforcesNoiseMessageLimit(t *testing.T) {
	enc, dec := newCipherPair(t)

	if _, err := enc.Encrypt(nil, make([]byte, MaxPlaintextSize)); err != nil {
		t.Fatalf("Encrypt(MaxPlaintextSize) error = %v", err)
	}
	if _, err := enc.Encrypt(nil, make([]byte, MaxPlaintextSize+1)); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("Encrypt(MaxPlaintextSize+1) error = %v, want ErrMessageTooLarge", err)
	}
	if _, err := dec.Decrypt(nil, make([]byte, noise.MaxMsgLen+1)); !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("Decrypt(oversized) error = %v, want ErrMessageTooLarge", err)
	}
}

func TestSecureCipherFailedDecryptDoesNotAdvanceNonce(t *testing.T) {
	enc, dec := newCipherPair(t)
	ct, _ := enc.Encrypt(nil, []byte("m"))
	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 1

	if _, err := dec.Decrypt(nil, tampered); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("Decrypt(tampered) error = %v, want ErrDecryptFailed", err)
	}
	if _, err := dec.Decrypt(nil, ct); err != nil {
		t.Fatalf("Decrypt(original) after tamper error = %v", err)
	}
}

func TestSecureCipherIsSafeForConcurrentUse(t *testing.T) {
	// Arrange
	const goroutines, perG = 8, 100
	enc, _ := newCipherPair(t)
	cts := make(chan []byte, goroutines*perG)
	var wg sync.WaitGroup

	// Act
	for range goroutines {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perG {
				ct, err := enc.Encrypt(nil, []byte("payload"))
				if err != nil {
					t.Errorf("Encrypt() error = %v", err)
					return
				}
				cts <- ct
			}
		}()
	}
	wg.Wait()
	close(cts)

	// Assert: every nonce was used exactly once, so every ciphertext is unique.
	if enc.Nonce() != goroutines*perG {
		t.Fatalf("nonce = %d, want %d", enc.Nonce(), goroutines*perG)
	}
	unique := make(map[string]struct{}, goroutines*perG)
	for ct := range cts {
		unique[string(ct)] = struct{}{}
	}
	if len(unique) != goroutines*perG {
		t.Fatalf("%d unique ciphertexts, want %d (nonce reuse)", len(unique), goroutines*perG)
	}
}
