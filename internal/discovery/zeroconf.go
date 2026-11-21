package discovery

import (
	"context"
	"fmt"
	"net"
	"net/netip"

	"github.com/grandcat/zeroconf"
)

// Zeroconf implements Announcer and Browser with github.com/grandcat/zeroconf.
// Ifaces restricts the interfaces used (all multicast-capable ones when nil).
type Zeroconf struct {
	Ifaces []net.Interface
}

// Announce registers the service and keeps it published until ctx is done.
func (z Zeroconf) Announce(ctx context.Context, instance string, port int, txt []string) error {
	srv, err := zeroconf.Register(instance, ServiceType, Domain, port, txt, z.Ifaces)
	if err != nil {
		return fmt.Errorf("mdns register: %w", err)
	}
	<-ctx.Done()
	srv.Shutdown()
	return nil
}

// Browse streams resolved instances until ctx is done.
func (z Zeroconf) Browse(ctx context.Context, found chan<- Entry) error {
	resolver, err := zeroconf.NewResolver(zeroconf.SelectIfaces(z.Ifaces))
	if err != nil {
		return fmt.Errorf("mdns resolver: %w", err)
	}
	entries := make(chan *zeroconf.ServiceEntry, foundBuffer)
	if err := resolver.Browse(ctx, ServiceType, Domain, entries); err != nil {
		return fmt.Errorf("mdns browse: %w", err)
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case se, ok := <-entries:
			if !ok {
				return nil
			}
			select {
			case found <- toEntry(se):
			case <-ctx.Done():
				return nil
			}
		}
	}
}

func toEntry(se *zeroconf.ServiceEntry) Entry {
	e := Entry{Instance: se.Instance, TXT: se.Text}
	if se.Port <= 0 || se.Port > maxPort {
		return e
	}
	port := uint16(se.Port) // #nosec G115 -- range checked above
	for _, ip := range append(append([]net.IP{}, se.AddrIPv4...), se.AddrIPv6...) {
		if a, ok := netip.AddrFromSlice(ip); ok {
			e.Addrs = append(e.Addrs, netip.AddrPortFrom(a.Unmap(), port))
		}
	}
	return e
}
