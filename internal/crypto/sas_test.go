package crypto

import (
	"bytes"
	"regexp"
	"slices"
	"testing"
)

func TestWordlistIsCanonicalBIP39(t *testing.T) {
	if len(sasWords) != 2048 {
		t.Fatalf("wordlist has %d words, want 2048", len(sasWords))
	}
	if sasWords[0] != "abandon" || sasWords[2047] != "zoo" {
		t.Fatalf("wordlist bounds = %q..%q, want abandon..zoo", sasWords[0], sasWords[2047])
	}
}

func TestDeriveSASFormat(t *testing.T) {
	digitsRe := regexp.MustCompile(`^[0-9]{6}$`)
	for seed := range byte(32) {
		hh := bytes.Repeat([]byte{seed}, 32)

		sas := DeriveSAS(hh)

		if !digitsRe.MatchString(sas.Digits) {
			t.Fatalf("Digits = %q, want 6 decimal digits", sas.Digits)
		}
		for _, w := range sas.Words {
			if !slices.Contains(sasWords, w) {
				t.Fatalf("word %q is not in the BIP-39 list", w)
			}
		}
	}
}

func TestDeriveSASIsDeterministicAndSensitive(t *testing.T) {
	hh := bytes.Repeat([]byte{0x11}, 32)
	other := bytes.Clone(hh)
	other[31] ^= 0x01

	if DeriveSAS(hh) != DeriveSAS(bytes.Clone(hh)) {
		t.Fatal("DeriveSAS is not deterministic")
	}
	if DeriveSAS(hh) == DeriveSAS(other) {
		t.Fatal("a one-bit change in the handshake hash did not change the SAS")
	}
}

// Known-answer vector pins the derivation so both peers (and future
// versions) stay interoperable. Regenerate only with a protocol version bump.
func TestDeriveSASKnownAnswer(t *testing.T) {
	hh := make([]byte, 32)

	got := DeriveSAS(hh)

	// Cross-checked independently with Python hashlib.blake2b.
	want := SAS{Digits: "765825", Words: [4]string{"gospel", "across", "art", "biology"}}
	if got != want {
		t.Fatalf("DeriveSAS(zeros) = %#v, want %#v", got, want)
	}
}

func TestSASStringContainsBothForms(t *testing.T) {
	sas := SAS{Digits: "012345", Words: [4]string{"abandon", "ability", "able", "zoo"}}

	if got, want := sas.String(), "012345 · abandon ability able zoo"; got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
}
