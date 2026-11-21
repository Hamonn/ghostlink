// Package discovery announces this node on the LAN via mDNS
// (_ghostlink._udp.local.) and feeds endpoints of discovered *trusted* peers
// to the session manager. Announcements carry only a truncated NodeID; the
// real identity is proven later by the Noise handshake, and the transport
// refuses a dialled node whose key does not match the expected peer.
package discovery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/storage"
)

const (
	// ServiceType is the DNS-SD service type.
	ServiceType = "_ghostlink._udp"
	// Domain is the mDNS domain.
	Domain = "local."

	idPrefixLen   = 16
	txtVersion    = "v=1"
	txtIDKey      = "id="
	maxEntryAddrs = 8
	foundBuffer   = 16
	maxPort       = 65535
)

var ErrInvalidConfig = errors.New("discovery: invalid config")

// Entry is one resolved service instance.
type Entry struct {
	Instance string
	TXT      []string
	Addrs    []netip.AddrPort
}

// Announcer publishes our service until ctx is done.
type Announcer interface {
	Announce(ctx context.Context, instance string, port int, txt []string) error
}

// Browser streams resolved instances into found until ctx is done.
type Browser interface {
	Browse(ctx context.Context, found chan<- Entry) error
}

// PeerLister lists trusted peers.
type PeerLister interface {
	List() ([]storage.Peer, error)
}

// EndpointSink receives endpoints of trusted peers (transport.Transport).
type EndpointSink interface {
	AddEndpoints(id crypto.NodeID, addrs []netip.AddrPort)
}

// Config configures a Service.
type Config struct {
	Self      crypto.NodeID
	Port      int // QUIC port to announce
	Announcer Announcer
	Browser   Browser
	Peers     PeerLister
	Sink      EndpointSink
	Logger    *slog.Logger
}

// Service runs announcement and browsing.
type Service struct {
	cfg    Config
	prefix string
}

// New validates cfg.
func New(cfg Config) (*Service, error) {
	switch {
	case cfg.Self == (crypto.NodeID{}):
		return nil, fmt.Errorf("%w: missing node ID", ErrInvalidConfig)
	case cfg.Port <= 0 || cfg.Port > maxPort:
		return nil, fmt.Errorf("%w: port %d", ErrInvalidConfig, cfg.Port)
	case cfg.Announcer == nil || cfg.Browser == nil:
		return nil, fmt.Errorf("%w: missing announcer or browser", ErrInvalidConfig)
	case cfg.Peers == nil || cfg.Sink == nil:
		return nil, fmt.Errorf("%w: missing peer lister or sink", ErrInvalidConfig)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &Service{cfg: cfg, prefix: InstanceName(cfg.Self)}, nil
}

// InstanceName is the mDNS instance name: a NodeID prefix, never the full ID.
func InstanceName(id crypto.NodeID) string {
	s := id.String()
	return s[:min(idPrefixLen, len(s))]
}

// TXTRecords returns the TXT records announced for id.
func TXTRecords(id crypto.NodeID) []string {
	return []string{txtVersion, txtIDKey + InstanceName(id)}
}

// Run announces and browses until ctx is done (returns nil) or either side
// fails (returns that error).
func (s *Service) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	found := make(chan Entry, foundBuffer)
	errc := make(chan error, 2)
	var wg sync.WaitGroup
	// Cancel first, then wait: the workers only return once ctx is done.
	defer func() {
		cancel()
		wg.Wait()
	}()
	wg.Go(func() {
		errc <- s.cfg.Announcer.Announce(ctx, s.prefix, s.cfg.Port, TXTRecords(s.cfg.Self))
	})
	wg.Go(func() { errc <- s.cfg.Browser.Browse(ctx, found) })

	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-found:
			s.handle(e)
		case err := <-errc:
			if err != nil {
				return fmt.Errorf("discovery: %w", err)
			}
		}
	}
}

// handle forwards usable endpoints of an entry that belongs to a trusted peer.
func (s *Service) handle(e Entry) {
	prefix, ok := parseTXT(e.TXT)
	if !ok || prefix == s.prefix {
		return
	}
	addrs := usableAddrs(e.Addrs)
	if len(addrs) == 0 {
		return
	}
	peers, err := s.cfg.Peers.List()
	if err != nil {
		s.cfg.Logger.Warn("discovery: list trusted peers", "err", err)
		return
	}
	for _, p := range peers {
		if strings.HasPrefix(p.NodeID.String(), prefix) {
			s.cfg.Logger.Debug("discovered trusted peer", "peer", p.NodeID.String(), "addrs", addrs)
			s.cfg.Sink.AddEndpoints(p.NodeID, slices.Clone(addrs))
		}
	}
}

func parseTXT(txt []string) (prefix string, ok bool) {
	if !slices.Contains(txt, txtVersion) {
		return "", false
	}
	for _, r := range txt {
		if v, found := strings.CutPrefix(r, txtIDKey); found && len(v) == idPrefixLen {
			return v, true
		}
	}
	return "", false
}

// usableAddrs keeps LAN addresses only: private (RFC 1918 / ULA) and IPv4
// link-local. mDNS is unauthenticated, so it must never steer us towards
// global addresses (reflection / dial-anywhere). IPv6 link-local is dropped
// because mDNS answers carry no interface zone to dial it with.
func usableAddrs(in []netip.AddrPort) []netip.AddrPort {
	out := make([]netip.AddrPort, 0, min(len(in), maxEntryAddrs))
	for _, ap := range in {
		if len(out) == maxEntryAddrs {
			break
		}
		a := ap.Addr().Unmap()
		dialable := a.IsPrivate() || (a.Is4() && a.IsLinkLocalUnicast())
		if !ap.IsValid() || ap.Port() == 0 || !dialable {
			continue
		}
		if ap = netip.AddrPortFrom(a, ap.Port()); !slices.Contains(out, ap) {
			out = append(out, ap)
		}
	}
	return out
}
