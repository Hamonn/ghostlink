package transport

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/hamonn/ghostlink/internal/nat"
	"github.com/hamonn/ghostlink/internal/protocol"
	"github.com/hamonn/ghostlink/internal/storage"
)

// punchCount is how many hole-punch packets precede a dial to an internet
// address: they open our NAT's mapping so the peer's simultaneous dial (or
// its answers) can get in.
const punchCount = 2

// readNonQUIC hands the socket's non-QUIC packets (STUN answers, peers'
// punch packets) to the STUN client until the transport closes.
func (t *Transport) readNonQUIC() {
	buf := make([]byte, 2048)
	for {
		n, from, err := t.qt.ReadNonQUICPacket(t.ctx, buf)
		if err != nil {
			return
		}
		t.stun.Handle(buf[:n], addrPortOf(from))
	}
}

// DiscoverPublic asks STUN servers ("host:port") for this socket's public
// address. The answer is the mapping peers on the internet must dial.
func (t *Transport) DiscoverPublic(ctx context.Context, servers []string) (netip.AddrPort, error) {
	return t.stun.Discover(ctx, servers)
}

func (t *Transport) punch(addr netip.AddrPort) {
	if !nat.Routable(addr) {
		return // LAN addresses need no hole
	}
	for range punchCount {
		if err := nat.Punch(t.qt, addr); err != nil {
			t.log.Debug("punch", "addr", addr, "err", err)
			return
		}
	}
}

// SetAdvertised sets where this node can be reached (LAN and public
// addresses) and tells every authenticated peer; peers authenticating later
// are told when they connect.
func (t *Transport) SetAdvertised(addrs []netip.AddrPort) {
	t.advMu.Lock()
	t.advertised = slices.Clone(addrs)
	t.advMu.Unlock()
	for _, s := range t.mgr.authenticated() {
		s.sendEndpoints()
	}
}

func (t *Transport) advertisedEndpoints() []string {
	t.advMu.RLock()
	defer t.advMu.RUnlock()
	out := make([]string, 0, min(len(t.advertised), protocol.MaxEndpoints))
	for _, a := range t.advertised {
		if usableEndpoint(a) && len(out) < protocol.MaxEndpoints {
			out = append(out, a.String())
		}
	}
	return out
}

// usableEndpoint accepts addresses another device could dial: internet or
// LAN unicast with a port (never loopback, multicast or unspecified).
func usableEndpoint(a netip.AddrPort) bool {
	ip := a.Addr().Unmap()
	return a.Port() != 0 && ip.IsGlobalUnicast() && !ip.IsLoopback()
}

// sendEndpoints tells the peer where we can be reached.
func (s *Session) sendEndpoints() {
	addrs := s.t.advertisedEndpoints()
	if len(addrs) == 0 || s.State() != StateAuthenticated {
		return
	}
	if err := s.send(protocol.MsgEndpoints, &protocol.Endpoints{Addrs: addrs}); err != nil {
		s.t.log.Debug("send endpoints", "peer", s.peer.String(), "err", err)
	}
}

// handleEndpoints records where a peer says it can be reached, as
// reconnect candidates (persisted; dialled after the next disconnect). Only
// authenticated peers may steer our dialling: a list that arrives while the
// session is still being verified (the peer confirmed the pairing just
// before us) is kept and applied once it is authenticated.
func (s *Session) handleEndpoints(fr protocol.Frame) error {
	var m protocol.Endpoints
	if err := protocol.Unmarshal(fr.Payload, &m); err != nil {
		return err
	}
	if s.State() != StateAuthenticated {
		s.mu.Lock()
		s.earlyEndpoints = m.Addrs
		s.mu.Unlock()
		return nil
	}
	s.applyEndpoints(m.Addrs)
	return nil
}

// applyPendingEndpoints applies a list received before authentication.
func (s *Session) applyPendingEndpoints() {
	s.mu.Lock()
	early := s.earlyEndpoints
	s.earlyEndpoints = nil
	s.mu.Unlock()
	if early != nil {
		s.applyEndpoints(early)
	}
}

func (s *Session) applyEndpoints(raw []string) {
	local := isLocal(s.remote.Addr())
	addrs := make([]netip.AddrPort, 0, len(raw))
	for _, r := range raw {
		a, err := netip.ParseAddrPort(r)
		if err != nil || !acceptEndpoint(a, local) {
			continue
		}
		a = netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
		if !slices.Contains(addrs, a) {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		return
	}
	if err := s.t.cfg.Peers.Touch(s.peer, time.Now(), addrs); err != nil {
		if !errors.Is(err, storage.ErrNotFound) {
			s.t.log.Warn("record peer endpoints", "peer", s.peer.String(), "err", err)
		}
		return // e.g. revoked meanwhile: not a peer to dial
	}
	s.t.mgr.addCandidates(s.peer, addrs)
}

// minEndpointPort rejects well-known service ports, so a peer cannot point
// our dialling at ssh, DNS, NTP and the like.
const minEndpointPort = 1024

// acceptEndpoint decides whether to dial an address a peer gave us: a
// routable internet address, or a LAN address only when the peer itself is
// on our local network; never zoned, reserved or a low port.
func acceptEndpoint(a netip.AddrPort, peerIsLocal bool) bool {
	ip := a.Addr()
	if ip.Zone() != "" || a.Port() < minEndpointPort || !usableEndpoint(a) || nat.Reserved(ip) {
		return false
	}
	if nat.Routable(a) {
		return true
	}
	return peerIsLocal && (ip.Unmap().IsPrivate() || ip.Unmap().IsLinkLocalUnicast())
}

// isLocal reports a peer address on our own network (or this machine).
func isLocal(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()
}
