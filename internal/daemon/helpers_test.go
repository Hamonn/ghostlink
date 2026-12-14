package daemon

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/ipc"
)

func nodeID(b byte) crypto.NodeID {
	var key [crypto.KeySize]byte
	key[0] = b
	return crypto.NodeIDFromPublicKey(key)
}

func TestResolvePeer(t *testing.T) {
	a, b := nodeID(1), nodeID(2)
	cands := []candidate{{id: a, alias: "laptop"}, {id: b, alias: "desk"}, {id: b}} // b listed twice
	sharedPrefix := commonPrefix(a.String(), b.String())

	tests := []struct {
		name    string
		ref     string
		want    crypto.NodeID
		wantErr error
	}{
		{name: "full id", ref: a.String(), want: a},
		{name: "alias case-insensitive", ref: "DESK", want: b},
		{name: "unique prefix", ref: a.String()[:minPrefixLen+4], want: a},
		{name: "duplicate candidate still unique", ref: b.String()[:minPrefixLen+4], want: b},
		{name: "unknown full id", ref: nodeID(3).String(), wantErr: ipc.ErrNotFound},
		{name: "unknown alias", ref: "nobody", wantErr: ipc.ErrNotFound},
		{name: "too short prefix", ref: a.String()[:minPrefixLen-1], wantErr: ipc.ErrNotFound},
		{name: "empty", ref: "  ", wantErr: ipc.ErrBadRequest},
	}
	if len(sharedPrefix) >= minPrefixLen {
		tests = append(tests, struct {
			name    string
			ref     string
			want    crypto.NodeID
			wantErr error
		}{name: "ambiguous prefix", ref: sharedPrefix, wantErr: ipc.ErrAmbiguous})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolvePeer(tt.ref, cands)

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("resolvePeer(%q) error = %v, want %v", tt.ref, err, tt.wantErr)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("resolvePeer(%q) = %v, %v; want %v", tt.ref, got, err, tt.want)
			}
		})
	}
}

func TestResolvePeerAmbiguousAlias(t *testing.T) {
	cands := []candidate{{id: nodeID(1), alias: "box"}, {id: nodeID(2), alias: "Box"}}

	_, err := resolvePeer("box", cands)

	if !errors.Is(err, ipc.ErrAmbiguous) {
		t.Fatalf("error = %v, want ErrAmbiguous", err)
	}
}

func commonPrefix(a, b string) string {
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	return a[:i]
}

func TestHubDeliversAndDropsSlowSubscribers(t *testing.T) {
	h := newHub()
	fast, cancelFast := h.subscribe()
	slow, _ := h.subscribe()

	for i := 0; i <= subscriberBuffer; i++ {
		h.publish(ipc.Event{Kind: ipc.EventUnlocked})
		<-fast // fast keeps up
	}

	n := 0
	for range slow { // closed after overflowing
		n++
	}
	if n != subscriberBuffer {
		t.Errorf("slow subscriber got %d events before being dropped, want %d", n, subscriberBuffer)
	}
	cancelFast()
	cancelFast() // idempotent
	if _, ok := <-fast; ok {
		t.Error("cancelled subscription still open")
	}
}

func TestHubCloseEndsSubscriptionsAndRejectsNewOnes(t *testing.T) {
	h := newHub()
	sub, _ := h.subscribe()

	h.close()

	if _, ok := <-sub; ok {
		t.Error("subscription open after close")
	}
	late, cancel := h.subscribe()
	defer cancel()
	if _, ok := <-late; ok {
		t.Error("subscription after close is open")
	}
	h.publish(ipc.Event{}) // must not panic
}

func TestInviteAddrs(t *testing.T) {
	lan := netip.MustParseAddr("192.168.1.20")
	local := func() ([]Addr, error) {
		return []Addr{
			netip.MustParseAddr("127.0.0.1"),
			lan,
			netip.MustParseAddr("fe80::1"),
			netip.MustParseAddr("2001:db8::5"),
			netip.MustParseAddr("169.254.3.4"),
		}, nil
	}
	failing := func() ([]Addr, error) { return nil, errors.New("no interfaces") }

	tests := []struct {
		name    string
		listen  string
		local   func() ([]Addr, error)
		want    []string
		wantErr bool
	}{
		{name: "ipv4 wildcard keeps v4 LAN addresses", listen: "0.0.0.0:7000", local: local, want: []string{"192.168.1.20:7000", "169.254.3.4:7000"}},
		{name: "ipv6 wildcard adds routable v6", listen: "[::]:7000", local: local, want: []string{"192.168.1.20:7000", "[2001:db8::5]:7000", "169.254.3.4:7000"}},
		{name: "bound to LAN address", listen: "192.168.1.20:7000", local: failing, want: []string{"192.168.1.20:7000"}},
		{name: "bound to loopback", listen: "127.0.0.1:7000", local: failing, want: nil},
		{name: "enumeration fails", listen: "0.0.0.0:7000", local: failing, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := inviteAddrs(netip.MustParseAddrPort(tt.listen), tt.local)

			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var gotS []string
			for _, ap := range got {
				gotS = append(gotS, ap.String())
			}
			if strings.Join(gotS, ",") != strings.Join(tt.want, ",") {
				t.Errorf("inviteAddrs() = %v, want %v", gotS, tt.want)
			}
		})
	}
}

func TestValidateAlias(t *testing.T) {
	tests := []struct {
		alias string
		ok    bool
	}{
		{"", true},
		{"Kita's laptop 💻", true},
		{strings.Repeat("x", maxAliasLen), true},
		{strings.Repeat("x", maxAliasLen+1), false},
		{"bad\nalias", false},
		{"\xff", false},
	}
	for _, tt := range tests {
		err := validateAlias(tt.alias)
		if (err == nil) != tt.ok {
			t.Errorf("validateAlias(%q) error = %v, want ok=%v", tt.alias, err, tt.ok)
		}
	}
}

func TestInterfaceAddrsListsSomething(t *testing.T) {
	addrs, err := interfaceAddrs()
	if err != nil {
		t.Fatalf("interfaceAddrs() error = %v", err)
	}
	for _, a := range addrs {
		if !a.IsValid() {
			t.Errorf("invalid address %v", a)
		}
	}
}

func TestKeystoreErrorMapping(t *testing.T) {
	tests := []struct {
		in   error
		want error
	}{
		{crypto.ErrWrongPassphrase, ipc.ErrBadPassphrase},
		{crypto.ErrPassphraseRequired, ipc.ErrBadPassphrase},
		{crypto.ErrInsecurePermissions, ipc.ErrBadRequest},
		{crypto.ErrCorruptKeyFile, ipc.ErrBadRequest},
	}
	for _, tt := range tests {
		if got := keystoreError(tt.in); !errors.Is(got, tt.want) {
			t.Errorf("keystoreError(%v) = %v, want %v", tt.in, got, tt.want)
		}
	}
	other := errors.New("disk on fire")
	if got := keystoreError(other); got != other {
		t.Errorf("keystoreError(other) = %v, want passthrough", got)
	}
}
