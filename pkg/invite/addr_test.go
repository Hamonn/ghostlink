package invite

import (
	"errors"
	"net/netip"
	"testing"
)

func TestNewRejectsUndialableAddresses(t *testing.T) {
	tests := []struct {
		name   string
		local  []netip.AddrPort
		public netip.AddrPort
	}{
		{"loopback local", []netip.AddrPort{mustAddr("127.0.0.1:4242")}, netip.AddrPort{}},
		{"ipv6 loopback local", []netip.AddrPort{mustAddr("[::1]:4242")}, netip.AddrPort{}},
		{"multicast local", []netip.AddrPort{mustAddr("224.0.0.251:5353")}, netip.AddrPort{}},
		{"broadcast local", []netip.AddrPort{mustAddr("255.255.255.255:9")}, netip.AddrPort{}},
		{"unspecified local", []netip.AddrPort{mustAddr("0.0.0.0:4242")}, netip.AddrPort{}},
		{"private public addr", nil, mustAddr("192.168.1.1:4242")},
		{"link-local public addr", nil, mustAddr("[fe80::1]:4242")},
		{"loopback public addr", nil, mustAddr("127.0.0.1:4242")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := New(testKey(t), tt.local, tt.public)

			if !errors.Is(err, ErrInvalidAddr) {
				t.Fatalf("New() error = %v, want ErrInvalidAddr", err)
			}
		})
	}
}

func TestNewAcceptsLANAddresses(t *testing.T) {
	local := []netip.AddrPort{mustAddr("192.168.1.5:4242"), mustAddr("[fe80::1]:4242"), mustAddr("[fd12::7]:4242")}

	if _, err := New(testKey(t), local, mustAddr("198.51.100.20:4242")); err != nil {
		t.Fatalf("New() error = %v", err)
	}
}
