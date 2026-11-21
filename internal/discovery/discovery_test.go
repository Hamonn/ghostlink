package discovery

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/storage"
	"go.uber.org/goleak"
)

// grandcat/zeroconf's probe goroutine finishes its announcement schedule with
// time.Sleep and ignores Shutdown, so it outlives Server.Shutdown by a few
// seconds. It exits on its own; only the integration test ever starts it.
func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m, goleak.IgnoreAnyFunction("github.com/grandcat/zeroconf.(*Server).probe"))
}

type recordingSink struct {
	mu    sync.Mutex
	calls map[crypto.NodeID][]netip.AddrPort
	seen  chan struct{}
}

func newSink() *recordingSink {
	return &recordingSink{calls: map[crypto.NodeID][]netip.AddrPort{}, seen: make(chan struct{}, 16)}
}

func (r *recordingSink) AddEndpoints(id crypto.NodeID, addrs []netip.AddrPort) {
	r.mu.Lock()
	r.calls[id] = append(r.calls[id], addrs...)
	r.mu.Unlock()
	r.seen <- struct{}{}
}

func (r *recordingSink) get(id crypto.NodeID) ([]netip.AddrPort, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.calls[id]
	return a, ok
}

func identity(t *testing.T) *crypto.Identity {
	t.Helper()
	id, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func trust(t *testing.T, peers storage.PeerStore, id *crypto.Identity) {
	t.Helper()
	if err := peers.Put(storage.Peer{NodeID: id.NodeID(), PublicKey: id.NoisePublic, VerifiedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
}

func entryFor(id crypto.NodeID, addrs ...string) Entry {
	e := Entry{Instance: InstanceName(id), TXT: TXTRecords(id)}
	for _, a := range addrs {
		e.Addrs = append(e.Addrs, netip.MustParseAddrPort(a))
	}
	return e
}

func newService(t *testing.T, self crypto.NodeID, peers PeerLister, sink EndpointSink) *Service {
	t.Helper()
	s, err := New(Config{
		Self: self, Port: 4242, Peers: peers, Sink: sink,
		Announcer: &fakeAnnouncer{}, Browser: &fakeBrowser{},
		Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAnnouncementCarriesTruncatedNodeIDOnly(t *testing.T) {
	id := identity(t).NodeID()

	txt := TXTRecords(id)
	name := InstanceName(id)

	if len(name) != idPrefixLen || !strings.HasPrefix(id.String(), name) {
		t.Fatalf("InstanceName() = %q, want first %d chars of %s", name, idPrefixLen, id)
	}
	if !slices.Contains(txt, "v=1") || !slices.Contains(txt, "id="+name) {
		t.Fatalf("TXTRecords() = %v, want v=1 and id=<prefix>", txt)
	}
	for _, r := range txt {
		if strings.Contains(r, id.String()) {
			t.Fatal("TXT record leaks the full NodeID")
		}
	}
}

func TestHandleForwardsEndpointsOfTrustedPeer(t *testing.T) {
	// Arrange
	store := storage.OpenMemory()
	self, peer := identity(t), identity(t)
	trust(t, store.Peers, peer)
	sink := newSink()
	s := newService(t, self.NodeID(), store.Peers, sink)

	// Act
	s.handle(entryFor(peer.NodeID(), "192.168.1.20:4242", "[fd00::20]:4242"))

	// Assert
	got, ok := sink.get(peer.NodeID())
	if !ok || len(got) != 2 {
		t.Fatalf("sink received %v (ok=%v), want both endpoints", got, ok)
	}
}

func TestHandleIgnoresUntrustedSelfAndMalformedEntries(t *testing.T) {
	store := storage.OpenMemory()
	self, stranger, peer := identity(t), identity(t), identity(t)
	trust(t, store.Peers, peer)
	badVersion := entryFor(peer.NodeID(), "192.168.1.20:4242")
	badVersion.TXT = []string{"v=2", "id=" + InstanceName(peer.NodeID())}
	noID := entryFor(peer.NodeID(), "192.168.1.20:4242")
	noID.TXT = []string{"v=1"}
	shortID := entryFor(peer.NodeID(), "192.168.1.20:4242")
	shortID.TXT = []string{"v=1", "id=" + InstanceName(peer.NodeID())[:4]}

	tests := []struct {
		name  string
		entry Entry
	}{
		{"untrusted peer", entryFor(stranger.NodeID(), "192.168.1.30:4242")},
		{"our own announcement", entryFor(self.NodeID(), "192.168.1.10:4242")},
		{"unsupported version", badVersion},
		{"missing id", noID},
		{"short id prefix", shortID},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sink := newSink()
			s := newService(t, self.NodeID(), store.Peers, sink)

			s.handle(tt.entry)

			if len(sink.calls) != 0 {
				t.Fatalf("sink was called: %v", sink.calls)
			}
		})
	}
}

func TestHandleDropsUndialableAddresses(t *testing.T) {
	// Arrange
	store := storage.OpenMemory()
	self, peer := identity(t), identity(t)
	trust(t, store.Peers, peer)
	sink := newSink()
	s := newService(t, self.NodeID(), store.Peers, sink)

	// Act
	s.handle(entryFor(peer.NodeID(),
		"127.0.0.1:4242",   // loopback
		"0.0.0.0:4242",     // unspecified
		"224.0.0.251:4242", // multicast
		"[fe80::1]:4242",   // IPv6 link-local without zone
		"10.0.0.7:0",       // no port
		"8.8.8.8:4242",     // global: mDNS must not steer us off-LAN
		"10.0.0.7:4242",    // the only usable one
	))

	// Assert
	got, _ := sink.get(peer.NodeID())
	if len(got) != 1 || got[0] != netip.MustParseAddrPort("10.0.0.7:4242") {
		t.Fatalf("forwarded %v, want only 10.0.0.7:4242", got)
	}
}

func TestHandleSkipsEntryWithoutUsableAddresses(t *testing.T) {
	store := storage.OpenMemory()
	self, peer := identity(t), identity(t)
	trust(t, store.Peers, peer)
	sink := newSink()
	s := newService(t, self.NodeID(), store.Peers, sink)

	s.handle(entryFor(peer.NodeID(), "127.0.0.1:4242"))

	if len(sink.calls) != 0 {
		t.Fatal("sink called without usable addresses")
	}
}

type fakeAnnouncer struct {
	mu       sync.Mutex
	instance string
	port     int
	txt      []string
	err      error
}

func (f *fakeAnnouncer) Announce(ctx context.Context, instance string, port int, txt []string) error {
	f.mu.Lock()
	f.instance, f.port, f.txt = instance, port, txt
	err := f.err
	f.mu.Unlock()
	if err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

type fakeBrowser struct{ entries []Entry }

func (f *fakeBrowser) Browse(ctx context.Context, found chan<- Entry) error {
	for _, e := range f.entries {
		select {
		case found <- e:
		case <-ctx.Done():
			return nil
		}
	}
	<-ctx.Done()
	return nil
}

func TestRunAnnouncesAndFeedsDiscoveredPeersUntilCancelled(t *testing.T) {
	// Arrange
	store := storage.OpenMemory()
	self, peer := identity(t), identity(t)
	trust(t, store.Peers, peer)
	sink := newSink()
	ann := &fakeAnnouncer{}
	s, err := New(Config{
		Self: self.NodeID(), Port: 4242, Peers: store.Peers, Sink: sink, Announcer: ann,
		Browser: &fakeBrowser{entries: []Entry{entryFor(peer.NodeID(), "192.168.1.20:4242")}},
		Logger:  slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)

	// Act
	go func() { errc <- s.Run(ctx) }()
	select {
	case <-sink.seen:
	case <-time.After(5 * time.Second):
		t.Fatal("discovered peer never reached the sink")
	}
	cancel()

	// Assert
	if err := <-errc; err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	ann.mu.Lock()
	defer ann.mu.Unlock()
	if ann.instance != InstanceName(self.NodeID()) || ann.port != 4242 {
		t.Fatalf("announced %q:%d, want %q:4242", ann.instance, ann.port, InstanceName(self.NodeID()))
	}
}

func TestRunReturnsAnnouncerFailure(t *testing.T) {
	store := storage.OpenMemory()
	boom := errors.New("multicast unavailable")
	s, err := New(Config{
		Self: identity(t).NodeID(), Port: 1, Peers: store.Peers, Sink: newSink(),
		Announcer: &fakeAnnouncer{err: boom}, Browser: &fakeBrowser{},
		Logger: slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := s.Run(context.Background()); !errors.Is(err, boom) {
		t.Fatalf("Run() error = %v, want announcer failure", err)
	}
}

func TestNewValidatesConfig(t *testing.T) {
	store := storage.OpenMemory()
	ok := Config{Self: crypto.NodeID{1}, Port: 1, Peers: store.Peers, Sink: newSink(), Announcer: &fakeAnnouncer{}, Browser: &fakeBrowser{}}
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{"zero self", func(c *Config) { c.Self = crypto.NodeID{} }},
		{"bad port", func(c *Config) { c.Port = 70000 }},
		{"no peers", func(c *Config) { c.Peers = nil }},
		{"no sink", func(c *Config) { c.Sink = nil }},
		{"no announcer", func(c *Config) { c.Announcer = nil }},
		{"no browser", func(c *Config) { c.Browser = nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := ok
			tt.mutate(&cfg)
			if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("New() error = %v, want ErrInvalidConfig", err)
			}
		})
	}
}
