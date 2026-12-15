// Package invite encodes and parses GhostLink invitation URIs:
//
//	ghostlink://v1/<Base58(CBOR{V, NodeID, PubKey, LocalAddrs, PublicAddr} || checksum)>
//
// checksum is the first 4 bytes of BLAKE2b-256("ghostlink-invite" || body).
// It catches typos and truncation, not tampering: the authenticity of the key
// is established later by the Noise handshake plus SAS verification.
package invite

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"github.com/fxamacker/cbor/v2"
	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/mr-tron/base58"
	"golang.org/x/crypto/blake2b"
)

const (
	scheme = "ghostlink://"
	// PathVersion is the URI version segment understood by this package.
	PathVersion = "v1"
	// Prefix is the full prefix of every v1 invite.
	Prefix = scheme + PathVersion + "/"
	// Version is the version field carried inside the encoded body.
	Version uint8 = 1
	// MaxLength bounds accepted invite strings (Base58 decoding is quadratic).
	MaxLength = 2048
	// MaxLocalAddrs bounds the number of LAN addresses in one invite.
	MaxLocalAddrs = 16

	checksumSize   = 4
	checksumDomain = "ghostlink-invite"
)

var (
	ErrInvalidScheme      = errors.New("invite: not a ghostlink:// URI")
	ErrUnsupportedVersion = errors.New("invite: unsupported invite version")
	ErrTooLong            = errors.New("invite: invite string too long")
	ErrMalformed          = errors.New("invite: malformed invite")
	ErrChecksum           = errors.New("invite: checksum mismatch (typo or truncated invite?)")
	// ErrTruncated (which also matches ErrChecksum) reports an invite shorter
	// than any complete one: almost always a copy that missed the end.
	ErrTruncated      = errors.New("invite: the invite is cut off")
	ErrNodeIDMismatch = errors.New("invite: node ID does not match public key")
	ErrTooManyAddrs   = errors.New("invite: too many local addresses")
	ErrInvalidAddr    = errors.New("invite: invalid address")
)

// Invite is everything a peer needs to dial and authenticate this node.
type Invite struct {
	NodeID     crypto.NodeID
	PublicKey  [crypto.KeySize]byte // static X25519 (Noise) key
	LocalAddrs []netip.AddrPort
	PublicAddr netip.AddrPort // zero value when unknown (no STUN result)
}

type wireInvite struct {
	V          uint8    `cbor:"1,keyasint"`
	NodeID     []byte   `cbor:"2,keyasint"`
	PublicKey  []byte   `cbor:"3,keyasint"`
	LocalAddrs [][]byte `cbor:"4,keyasint,omitempty"`
	PublicAddr []byte   `cbor:"5,keyasint,omitempty"`
}

var (
	encMode cbor.EncMode
	decMode cbor.DecMode
)

func init() {
	var err error
	// Options are static; failure here is a programming error.
	if encMode, err = cbor.CoreDetEncOptions().EncMode(); err != nil {
		panic(fmt.Sprintf("invite: cbor enc mode: %v", err))
	}
	decMode, err = cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		MaxNestedLevels:  4,
		MaxArrayElements: 64,
		MaxMapPairs:      16,
	}.DecMode()
	if err != nil {
		panic(fmt.Sprintf("invite: cbor dec mode: %v", err))
	}
}

// New builds a validated invite for pub, normalising the addresses
// (IPv4-mapped IPv6 is unmapped, interface zones are dropped).
func New(pub [crypto.KeySize]byte, local []netip.AddrPort, public netip.AddrPort) (Invite, error) {
	inv := Invite{
		NodeID:     crypto.NodeIDFromPublicKey(pub),
		PublicKey:  pub,
		PublicAddr: normalise(public),
	}
	if len(local) > 0 {
		inv.LocalAddrs = make([]netip.AddrPort, len(local))
		for i, ap := range local {
			inv.LocalAddrs[i] = normalise(ap)
		}
	}
	if err := inv.Validate(); err != nil {
		return Invite{}, err
	}
	return inv, nil
}

func normalise(ap netip.AddrPort) netip.AddrPort {
	if !ap.IsValid() {
		return ap
	}
	return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port())
}

// Validate checks key/NodeID consistency and address sanity.
func (inv Invite) Validate() error {
	if inv.PublicKey == [crypto.KeySize]byte{} {
		return fmt.Errorf("%w: all-zero public key", ErrMalformed)
	}
	want := crypto.NodeIDFromPublicKey(inv.PublicKey)
	if subtle.ConstantTimeCompare(inv.NodeID[:], want[:]) != 1 {
		return ErrNodeIDMismatch
	}
	if len(inv.LocalAddrs) > MaxLocalAddrs {
		return fmt.Errorf("%w: %d > %d", ErrTooManyAddrs, len(inv.LocalAddrs), MaxLocalAddrs)
	}
	for _, ap := range inv.LocalAddrs {
		if err := validateLocalAddr(ap); err != nil {
			return err
		}
	}
	if inv.PublicAddr != (netip.AddrPort{}) {
		return validatePublicAddr(inv.PublicAddr)
	}
	return nil
}

// validateLocalAddr accepts unicast LAN addresses (private, ULA, link-local)
// and rejects loopback, multicast, broadcast and unspecified ones, so a
// hostile invite cannot steer the dialer at local services.
func validateLocalAddr(ap netip.AddrPort) error {
	if !ap.IsValid() || ap.Port() == 0 {
		return fmt.Errorf("%w: %q", ErrInvalidAddr, ap)
	}
	if a := ap.Addr(); !a.IsGlobalUnicast() && !a.IsLinkLocalUnicast() {
		return fmt.Errorf("%w: %q is not a dialable unicast address", ErrInvalidAddr, ap)
	}
	return nil
}

// validatePublicAddr additionally requires a globally routable address.
func validatePublicAddr(ap netip.AddrPort) error {
	if err := validateLocalAddr(ap); err != nil {
		return err
	}
	if a := ap.Addr(); !a.IsGlobalUnicast() || a.IsPrivate() {
		return fmt.Errorf("%w: public address %q is not globally routable", ErrInvalidAddr, ap)
	}
	return nil
}

// Encode renders the invite as a ghostlink://v1/ URI.
func (inv Invite) Encode() (string, error) {
	if err := inv.Validate(); err != nil {
		return "", err
	}
	payload, err := encMode.Marshal(toWire(inv))
	if err != nil {
		return "", fmt.Errorf("invite: encode: %w", err)
	}
	sum := checksum(payload)
	s := Prefix + base58.Encode(append(payload, sum[:]...))
	if len(s) > MaxLength {
		return "", fmt.Errorf("%w: %d chars", ErrTooLong, len(s))
	}
	return s, nil
}

// Parse decodes and fully validates an invite URI. Surrounding whitespace
// (e.g. from copy-paste) is ignored.
func Parse(s string) (Invite, error) {
	// Invites never contain whitespace: drop all of it, so an invite that a
	// terminal wrapped onto several lines still parses.
	s = strings.Join(strings.Fields(s), "")
	if len(s) > MaxLength {
		return Invite{}, fmt.Errorf("%w: %d chars", ErrTooLong, len(s))
	}
	rest, ok := strings.CutPrefix(s, scheme)
	if !ok {
		return Invite{}, ErrInvalidScheme
	}
	ver, body, ok := strings.Cut(rest, "/")
	if !ok {
		return Invite{}, fmt.Errorf("%w: missing version segment", ErrMalformed)
	}
	if ver != PathVersion {
		return Invite{}, fmt.Errorf("%w: %q", ErrUnsupportedVersion, ver)
	}

	payload, err := decodeChecked(body)
	if errors.Is(err, ErrChecksum) {
		if shortest := minBodyLen(); len(body) < shortest {
			return Invite{}, fmt.Errorf("%w (%w): it has %d characters after %q but a complete invite has at least %d; "+
				"it was probably cut off when copying. Copy the whole line, or use `ghostlink invite --copy`",
				ErrTruncated, ErrChecksum, len(body), Prefix, shortest)
		}
	}
	if err != nil {
		return Invite{}, err
	}
	var w wireInvite
	if err := decMode.Unmarshal(payload, &w); err != nil {
		return Invite{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if w.V != Version {
		return Invite{}, fmt.Errorf("%w: body version %d", ErrUnsupportedVersion, w.V)
	}
	inv, err := fromWire(w)
	if err != nil {
		return Invite{}, err
	}
	if err := inv.Validate(); err != nil {
		return Invite{}, err
	}
	return inv, nil
}

// minBodyLen is the length of the shortest complete invite body (one with
// no addresses), less a little slack for Base58's variable length.
var minBodyLen = sync.OnceValue(func() int {
	inv, err := New([crypto.KeySize]byte{1}, nil, netip.AddrPort{})
	if err != nil {
		panic(fmt.Sprintf("invite: reference invite: %v", err)) // static input
	}
	s, err := inv.Encode()
	if err != nil {
		panic(fmt.Sprintf("invite: reference invite: %v", err))
	}
	const slack = 2
	return len(s) - len(Prefix) - slack
})

func decodeChecked(body string) ([]byte, error) {
	raw, err := base58.Decode(body)
	if err != nil {
		return nil, fmt.Errorf("%w: base58: %w", ErrMalformed, err)
	}
	if len(raw) <= checksumSize {
		return nil, fmt.Errorf("%w: %d bytes is too short", ErrMalformed, len(raw))
	}
	payload, got := raw[:len(raw)-checksumSize], raw[len(raw)-checksumSize:]
	want := checksum(payload)
	if subtle.ConstantTimeCompare(got, want[:]) != 1 {
		return nil, ErrChecksum
	}
	return payload, nil
}

func checksum(payload []byte) [checksumSize]byte {
	h, err := blake2b.New256(nil)
	if err != nil {
		// Unkeyed BLAKE2b construction cannot fail.
		panic(fmt.Sprintf("invite: blake2b: %v", err))
	}
	h.Write([]byte(checksumDomain))
	h.Write(payload)
	return [checksumSize]byte(h.Sum(nil))
}

func toWire(inv Invite) wireInvite {
	w := wireInvite{V: Version, NodeID: inv.NodeID[:], PublicKey: inv.PublicKey[:]}
	for _, ap := range inv.LocalAddrs {
		w.LocalAddrs = append(w.LocalAddrs, mustMarshalAddr(ap))
	}
	if inv.PublicAddr.IsValid() {
		w.PublicAddr = mustMarshalAddr(inv.PublicAddr)
	}
	return w
}

// mustMarshalAddr encodes an AddrPort; netip's MarshalBinary never fails.
func mustMarshalAddr(ap netip.AddrPort) []byte {
	b, err := ap.MarshalBinary()
	if err != nil {
		panic(fmt.Sprintf("invite: marshal %v: %v", ap, err))
	}
	return b
}

func fromWire(w wireInvite) (Invite, error) {
	if len(w.NodeID) != len(crypto.NodeID{}) || len(w.PublicKey) != crypto.KeySize {
		return Invite{}, fmt.Errorf("%w: bad key or node ID length", ErrMalformed)
	}
	if len(w.LocalAddrs) > MaxLocalAddrs {
		return Invite{}, fmt.Errorf("%w: %d > %d", ErrTooManyAddrs, len(w.LocalAddrs), MaxLocalAddrs)
	}
	inv := Invite{NodeID: crypto.NodeID(w.NodeID), PublicKey: [crypto.KeySize]byte(w.PublicKey)}
	for _, b := range w.LocalAddrs {
		ap, err := unmarshalAddr(b)
		if err != nil {
			return Invite{}, err
		}
		inv.LocalAddrs = append(inv.LocalAddrs, ap)
	}
	if len(w.PublicAddr) > 0 {
		ap, err := unmarshalAddr(w.PublicAddr)
		if err != nil {
			return Invite{}, err
		}
		inv.PublicAddr = ap
	}
	return inv, nil
}

func unmarshalAddr(b []byte) (netip.AddrPort, error) {
	var ap netip.AddrPort
	if err := ap.UnmarshalBinary(b); err != nil {
		return netip.AddrPort{}, fmt.Errorf("%w: %w", ErrInvalidAddr, err)
	}
	return normalise(ap), nil
}
