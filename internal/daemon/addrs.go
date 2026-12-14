package daemon

import (
	"fmt"
	"net"
	"net/netip"

	"github.com/hamonn/ghostlink/pkg/invite"
)

// interfaceAddrs lists the host's interface addresses.
func interfaceAddrs() ([]Addr, error) {
	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("list interface addresses: %w", err)
	}
	out := make([]Addr, 0, len(ifAddrs))
	for _, a := range ifAddrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out, nil
}

// inviteAddrs picks the addresses a peer on the LAN can dial: the explicit
// listen address when bound to one, else every routable unicast interface
// address (IPv6 link-local is skipped: it is useless without a zone).
func inviteAddrs(listen netip.AddrPort, localAddrs func() ([]Addr, error)) ([]netip.AddrPort, error) {
	port := listen.Port()
	if a := listen.Addr(); !a.IsUnspecified() {
		if dialable(a) {
			return []netip.AddrPort{listen}, nil
		}
		return nil, nil
	}
	addrs, err := localAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.AddrPort
	for _, a := range addrs {
		a = a.Unmap()
		if a.Is6() && listen.Addr().Is4() {
			continue // an IPv4-only socket cannot be reached over IPv6
		}
		if dialable(a) && len(out) < invite.MaxLocalAddrs {
			out = append(out, netip.AddrPortFrom(a, port))
		}
	}
	return out, nil
}

func dialable(a netip.Addr) bool {
	a = a.Unmap()
	if a.IsLoopback() || (a.Is6() && a.IsLinkLocalUnicast()) {
		return false
	}
	return a.IsGlobalUnicast() || a.IsLinkLocalUnicast()
}
