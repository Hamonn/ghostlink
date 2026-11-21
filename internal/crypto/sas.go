package crypto

import (
	_ "embed"
	"encoding/binary"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// bip39English is the canonical BIP-39 English wordlist
// (SHA-256 2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda).
//
//go:embed bip39_english.txt
var bip39English string

const (
	sasDomain       = "ghostlink-sas-v1"
	sasDigitsModulo = 1_000_000
	sasWordCount    = 4
	sasWordBits     = 11
	bip39WordCount  = 1 << sasWordBits
)

var sasWords = mustParseWordlist(bip39English)

func mustParseWordlist(raw string) []string {
	words := strings.Fields(raw)
	if len(words) != bip39WordCount {
		// The list is embedded at build time; a mismatch is a build defect.
		panic(fmt.Sprintf("crypto: embedded wordlist has %d words, want %d", len(words), bip39WordCount))
	}
	return words
}

// SAS is a short authentication string both users compare out of band.
//
// Security note: an active MITM chooses its own ephemeral keys and can grind
// for a colliding SAS. Six digits give only ~20 bits and are grindable in
// real time; the four words give 44 bits. UIs should ask users to compare the
// words (and rely on TOFU for subsequent sessions).
type SAS struct {
	Digits string
	Words  [sasWordCount]string
}

func (s SAS) String() string {
	return s.Digits + " · " + strings.Join(s.Words[:], " ")
}

// DeriveSAS maps a Noise handshake hash to a 6-digit code and 4 BIP-39 words:
// d = BLAKE2b-256("ghostlink-sas-v1" || h); digits = BE64(d[0:8]) mod 10^6;
// words = four consecutive 11-bit indices from the top of BE64(d[8:16]).
func DeriveSAS(handshakeHash []byte) SAS {
	h, err := blake2b.New256(nil)
	if err != nil {
		// Unkeyed BLAKE2b construction cannot fail.
		panic(fmt.Sprintf("crypto: blake2b: %v", err))
	}
	h.Write([]byte(sasDomain))
	h.Write(handshakeHash)
	d := h.Sum(nil)

	sas := SAS{Digits: fmt.Sprintf("%06d", binary.BigEndian.Uint64(d[0:8])%sasDigitsModulo)}
	bits := binary.BigEndian.Uint64(d[8:16])
	for i := range sasWordCount {
		idx := (bits >> (64 - sasWordBits*(i+1))) & (bip39WordCount - 1)
		sas.Words[i] = sasWords[idx]
	}
	return sas
}
