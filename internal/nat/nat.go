// Package nat finds this node's public address with STUN and opens NAT
// mappings ("hole punching") towards peers.
//
// STUN runs on the transport's own UDP socket (quic-go hands non-QUIC
// packets to Handle), so the mapping STUN reports is exactly the one peers
// must use. Only the public address goes to the STUN server: no keys, no
// identity, no messages.
package nat

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/pion/stun/v3"
)

const defaultTimeout = 2 * time.Second

// ErrNoAnswer reports that no STUN server returned a mapped address.
var ErrNoAnswer = errors.New("nat: no STUN server answered")

// Sender writes packets on the shared socket (a *quic.Transport).
type Sender interface {
	WriteTo(b []byte, addr net.Addr) (int, error)
}

// Client asks STUN servers for this socket's public address.
type Client struct {
	send    Sender
	timeout time.Duration

	mu      sync.Mutex
	waiting map[[stun.TransactionIDSize]byte]pending
}

type pending struct {
	server netip.AddrPort
	answer chan netip.AddrPort
}

// NewClient sends through send. Feed received non-QUIC packets to Handle.
func NewClient(send Sender) *Client {
	return &Client{send: send, timeout: defaultTimeout, waiting: make(map[[stun.TransactionIDSize]byte]pending)}
}

// Discover asks servers ("host:port") in order and returns the first
// public address reported.
func (c *Client) Discover(ctx context.Context, servers []string) (netip.AddrPort, error) {
	var lastErr error
	for _, server := range servers {
		if err := ctx.Err(); err != nil {
			return netip.AddrPort{}, err
		}
		addr, err := resolve(ctx, server)
		if err != nil {
			lastErr = err
			continue
		}
		got, err := c.ask(ctx, addr)
		if err == nil {
			return got, nil
		}
		if ctx.Err() != nil {
			return netip.AddrPort{}, ctx.Err()
		}
		lastErr = err
	}
	if lastErr != nil {
		return netip.AddrPort{}, fmt.Errorf("%w: %w", ErrNoAnswer, lastErr)
	}
	return netip.AddrPort{}, ErrNoAnswer
}

func resolve(ctx context.Context, server string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(server); err == nil {
		return ap, nil
	}
	host, portStr, err := net.SplitHostPort(server)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("nat: STUN server %q: %w", server, err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("nat: STUN server %q: bad port", server)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}, fmt.Errorf("nat: resolve %q: %w", host, err)
	}
	ip := ips[0]
	for _, cand := range ips { // the socket is dual-stack; IPv4 maps more NATs
		if cand.Unmap().Is4() {
			ip = cand
			break
		}
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(port)), nil
}

func (c *Client) ask(ctx context.Context, server netip.AddrPort) (netip.AddrPort, error) {
	req, err := stun.Build(stun.TransactionID, stun.BindingRequest)
	if err != nil {
		return netip.AddrPort{}, err
	}
	answer := make(chan netip.AddrPort, 1)
	c.mu.Lock()
	c.waiting[req.TransactionID] = pending{server: server, answer: answer}
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.waiting, req.TransactionID)
		c.mu.Unlock()
	}()
	if _, err := c.send.WriteTo(req.Raw, net.UDPAddrFromAddrPort(server)); err != nil {
		return netip.AddrPort{}, fmt.Errorf("nat: send to %v: %w", server, err)
	}
	timer := time.NewTimer(c.timeout)
	defer timer.Stop()
	select {
	case got := <-answer:
		return got, nil
	case <-timer.C:
		return netip.AddrPort{}, fmt.Errorf("nat: %v did not answer", server)
	case <-ctx.Done():
		return netip.AddrPort{}, ctx.Err()
	}
}

// Handle takes a received non-QUIC packet. It reports whether the packet
// was the answer to one of our requests (anything else is ignored).
func (c *Client) Handle(pkt []byte, from netip.AddrPort) bool {
	if !stun.IsMessage(pkt) {
		return false
	}
	m := &stun.Message{Raw: append([]byte(nil), pkt...)}
	if m.Decode() != nil || m.Type != stun.BindingSuccess {
		return false
	}
	c.mu.Lock()
	p, ok := c.waiting[m.TransactionID]
	c.mu.Unlock()
	// The answer must come from the server we asked.
	if !ok || from.Addr().Unmap() != p.server.Addr().Unmap() || from.Port() != p.server.Port() {
		return false
	}
	answer := p.answer
	var xor stun.XORMappedAddress
	if xor.GetFrom(m) != nil {
		return false
	}
	ip, ok := netip.AddrFromSlice(xor.IP)
	if !ok || xor.Port <= 0 || xor.Port > 65535 {
		return false
	}
	select {
	case answer <- netip.AddrPortFrom(ip.Unmap(), uint16(xor.Port)):
	default:
	}
	return true
}

// Punch sends a small packet to addr so this side's NAT lets addr's packets
// in. It is a STUN Binding indication, which QUIC endpoints ignore.
func Punch(send Sender, addr netip.AddrPort) error {
	m, err := stun.Build(stun.TransactionID, stun.NewType(stun.MethodBinding, stun.ClassIndication))
	if err != nil {
		return err
	}
	_, err = send.WriteTo(m.Raw, net.UDPAddrFromAddrPort(addr))
	return err
}

// Routable reports whether addr is reachable across the internet (as
// opposed to loopback, link-local or private LAN addresses).
func Routable(addr netip.AddrPort) bool {
	a := addr.Addr().Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !Reserved(a)
}

// reserved ranges are not reachable across the internet as unicast hosts:
// carrier-grade NAT, IETF protocol assignments, benchmarking, class E.
// (The documentation ranges stay allowed: nothing answers there.)
var reserved = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// Reserved reports special-purpose addresses no peer should be dialled at,
// including IPv4 x.x.x.255 (often a directed broadcast).
func Reserved(a netip.Addr) bool {
	a = a.Unmap()
	if a.Is4() && a.As4()[3] == 255 {
		return true
	}
	for _, p := range reserved {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
