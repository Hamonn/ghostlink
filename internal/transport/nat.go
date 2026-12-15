package transport

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/hamonn/ghostlink/internal/nat"
	"github.com/hamonn/ghostlink/internal/protocol"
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

// handleEndpoints records where an authenticated peer says it can be
// reached, as reconnect candidates (persisted, and dialled right away).
func (s *Session) handleEndpoints(fr protocol.Frame) error {
	var m protocol.Endpoints
	if err := protocol.Unmarshal(fr.Payload, &m); err != nil {
		return err
	}
	if s.State() != StateAuthenticated {
		return nil // only trusted peers may steer our dialling
	}
	addrs := make([]netip.AddrPort, 0, len(m.Addrs))
	for _, raw := range m.Addrs {
		a, err := netip.ParseAddrPort(raw)
		if err == nil && usableEndpoint(a) {
			addrs = append(addrs, netip.AddrPortFrom(a.Addr().Unmap(), a.Port()))
		}
	}
	if len(addrs) == 0 {
		return nil
	}
	if err := s.t.cfg.Peers.Touch(s.peer, time.Now(), addrs); err != nil {
		s.t.log.Warn("record peer endpoints", "peer", s.peer.String(), "err", err)
	}
	s.t.mgr.addCandidates(s.peer, addrs)
	return nil
}
