package invite

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/mr-tron/base58"
)

func testKey(t *testing.T) [crypto.KeySize]byte {
	t.Helper()
	id, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	return id.NoisePublic
}

func mustAddr(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func TestEncodeParseRoundTrip(t *testing.T) {
	tests := []struct {
		name   string
		local  []netip.AddrPort
		public netip.AddrPort
	}{
		{"no addresses", nil, netip.AddrPort{}},
		{"ipv4 and ipv6 with public", []netip.AddrPort{mustAddr("192.168.1.10:4242"), mustAddr("[fd00::1]:4242")}, mustAddr("203.0.113.7:51820")},
		{"local only", []netip.AddrPort{mustAddr("10.0.0.2:9000")}, netip.AddrPort{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			inv, err := New(testKey(t), tt.local, tt.public)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			// Act
			s, err := inv.Encode()
			if err != nil {
				t.Fatalf("Encode() error = %v", err)
			}
			got, err := Parse(s)

			// Assert
			if err != nil {
				t.Fatalf("Parse() error = %v", err)
			}
			if !strings.HasPrefix(s, Prefix) {
				t.Fatalf("invite %q lacks prefix %q", s, Prefix)
			}
			if !reflect.DeepEqual(got, inv) {
				t.Fatalf("round trip mismatch:\n got  %+v\n want %+v", got, inv)
			}
		})
	}
}

func TestNewDerivesNodeIDFromKey(t *testing.T) {
	key := testKey(t)

	inv, err := New(key, nil, netip.AddrPort{})

	if err != nil {
		t.Fatal(err)
	}
	if inv.NodeID != crypto.NodeIDFromPublicKey(key) {
		t.Fatal("New() did not derive NodeID from the public key")
	}
}

func TestNewNormalisesAddresses(t *testing.T) {
	// IPv4-mapped IPv6 is unmapped; interface zones are meaningless remotely.
	inv, err := New(testKey(t), []netip.AddrPort{mustAddr("[::ffff:10.1.2.3]:80"), mustAddr("[fe80::1%eth0]:80")}, netip.AddrPort{})
	if err != nil {
		t.Fatal(err)
	}

	if got := inv.LocalAddrs[0].String(); got != "10.1.2.3:80" {
		t.Errorf("mapped address = %s, want 10.1.2.3:80", got)
	}
	if got := inv.LocalAddrs[1].Addr().Zone(); got != "" {
		t.Errorf("zone = %q, want stripped", got)
	}
}

func TestParseToleratesSurroundingWhitespace(t *testing.T) {
	inv, _ := New(testKey(t), nil, netip.AddrPort{})
	s, _ := inv.Encode()

	if _, err := Parse("  " + s + "\n"); err != nil {
		t.Fatalf("Parse() with whitespace error = %v", err)
	}
}

func TestNewRejectsInvalidInput(t *testing.T) {
	tooMany := make([]netip.AddrPort, MaxLocalAddrs+1)
	for i := range tooMany {
		tooMany[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), 1000)
	}
	tests := []struct {
		name    string
		key     [crypto.KeySize]byte
		local   []netip.AddrPort
		public  netip.AddrPort
		wantErr error
	}{
		{"zero key", [crypto.KeySize]byte{}, nil, netip.AddrPort{}, ErrMalformed},
		{"too many addrs", testKey(t), tooMany, netip.AddrPort{}, ErrTooManyAddrs},
		{"zero port", testKey(t), []netip.AddrPort{mustAddr("10.0.0.1:0")}, netip.AddrPort{}, ErrInvalidAddr},
		{"invalid local addr", testKey(t), []netip.AddrPort{{}}, netip.AddrPort{}, ErrInvalidAddr},
		{"public zero port", testKey(t), nil, mustAddr("203.0.113.1:0"), ErrInvalidAddr},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(tt.key, tt.local, tt.public)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("New() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestParseRejectsInvalidInvites(t *testing.T) {
	key := testKey(t)
	valid, _ := New(key, []netip.AddrPort{mustAddr("192.168.0.2:4242")}, netip.AddrPort{})
	validStr, _ := valid.Encode()
	body := strings.TrimPrefix(validStr, Prefix)

	goodWire := toWire(valid)
	wrongVersion := goodWire
	wrongVersion.V = 2
	otherID := crypto.NodeIDFromPublicKey(testKey(t))
	mismatched := goodWire
	mismatched.NodeID = otherID[:]

	tests := []struct {
		name    string
		in      string
		wantErr error
	}{
		{"empty", "", ErrInvalidScheme},
		{"wrong scheme", "https://v1/" + body, ErrInvalidScheme},
		{"missing version separator", "ghostlink://" + body, ErrMalformed},
		{"future path version", "ghostlink://v2/" + body, ErrUnsupportedVersion},
		{"invalid base58 alphabet", Prefix + "0OIl", ErrMalformed},
		{"too short for checksum", Prefix + base58.Encode([]byte{1, 2, 3}), ErrMalformed},
		{"corrupted checksum", Prefix + flipChar(body), ErrChecksum},
		{"too long", Prefix + strings.Repeat("1", MaxLength), ErrTooLong},
		{"body version 2", Prefix + mustEncodeWire(t, wrongVersion), ErrUnsupportedVersion},
		{"node id does not match key", Prefix + mustEncodeWire(t, mismatched), ErrNodeIDMismatch},
		{"checksum ok but not cbor", Prefix + encodeRaw([]byte("plain text")), ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse(tt.in)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Parse() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestParseRejectsTooManyAddrsFromWire(t *testing.T) {
	// Arrange: a hand-crafted invite bypassing New's validation.
	inv, _ := New(testKey(t), nil, netip.AddrPort{})
	w := toWire(inv)
	for i := range MaxLocalAddrs + 1 {
		ap := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), 1)
		b, _ := ap.MarshalBinary()
		w.LocalAddrs = append(w.LocalAddrs, b)
	}

	// Act
	_, err := Parse(Prefix + mustEncodeWire(t, w))

	// Assert
	if !errors.Is(err, ErrTooManyAddrs) {
		t.Fatalf("Parse() error = %v, want ErrTooManyAddrs", err)
	}
}

func TestParseRejectsGarbageAddressBytes(t *testing.T) {
	inv, _ := New(testKey(t), nil, netip.AddrPort{})
	w := toWire(inv)
	w.LocalAddrs = [][]byte{{0xff, 0xff}}

	_, err := Parse(Prefix + mustEncodeWire(t, w))

	if !errors.Is(err, ErrInvalidAddr) {
		t.Fatalf("Parse() error = %v, want ErrInvalidAddr", err)
	}
}

func FuzzParse(f *testing.F) {
	inv, _ := New([crypto.KeySize]byte{9}, []netip.AddrPort{mustAddr("10.0.0.1:1")}, mustAddr("1.2.3.4:5"))
	s, _ := inv.Encode()
	f.Add(s)
	f.Add(Prefix)
	f.Add("ghostlink://v1/1111")
	f.Fuzz(func(t *testing.T, in string) {
		got, err := Parse(in)
		if err != nil {
			return
		}
		// Anything accepted must re-encode to an invite that parses identically.
		re, err := got.Encode()
		if err != nil {
			t.Fatalf("Encode() of parsed invite failed: %v", err)
		}
		again, err := Parse(re)
		if err != nil || !reflect.DeepEqual(again, got) {
			t.Fatalf("re-parse mismatch: %v", err)
		}
	})
}

func mustEncodeWire(t *testing.T, w wireInvite) string {
	t.Helper()
	payload, err := encMode.Marshal(w)
	if err != nil {
		t.Fatal(err)
	}
	return encodeRaw(payload)
}

func encodeRaw(payload []byte) string {
	sum := checksum(payload)
	return base58.Encode(append(payload, sum[:]...))
}

func flipChar(s string) string {
	b := []byte(s)
	i := len(b) - 1
	if b[i] == '2' {
		b[i] = '3'
	} else {
		b[i] = '2'
	}
	return string(b)
}

func validInvite(t *testing.T) string {
	t.Helper()
	inv, err := New([crypto.KeySize]byte{7, 7, 7}, []netip.AddrPort{netip.MustParseAddrPort("192.168.1.20:4242")}, netip.AddrPort{})
	if err != nil {
		t.Fatal(err)
	}
	s, err := inv.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestParseExplainsATruncatedInvite(t *testing.T) {
	s := validInvite(t)
	cut := s[:len(Prefix)+(len(s)-len(Prefix))/2]

	_, err := Parse(cut)

	if !errors.Is(err, ErrTruncated) || !errors.Is(err, ErrChecksum) {
		t.Fatalf("Parse(truncated) error = %v, want ErrTruncated (and ErrChecksum)", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, "cut off") || !strings.Contains(msg, "--copy") {
		t.Errorf("message does not explain the problem: %q", msg)
	}
}

func TestParseReportsAMistypedInviteAsSuch(t *testing.T) {
	s := []byte(validInvite(t))
	i := len(s) - 3
	if s[i] == 'a' {
		s[i] = 'b'
	} else {
		s[i] = 'a'
	}

	_, err := Parse(string(s))

	if !errors.Is(err, ErrChecksum) || errors.Is(err, ErrTruncated) {
		t.Fatalf("Parse(mistyped) error = %v, want ErrChecksum only", err)
	}
}

func TestParseJoinsAnInviteSplitAcrossLines(t *testing.T) {
	s := validInvite(t)
	mid := len(s) / 2
	wrapped := s[:mid] + "\n  " + s[mid:] + " \n"

	got, err := Parse(wrapped)

	want, _ := Parse(s)
	if err != nil || got.NodeID != want.NodeID {
		t.Fatalf("Parse(wrapped) = %v, %v", got.NodeID, err)
	}
}
