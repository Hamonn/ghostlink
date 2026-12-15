package transport

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/protocol"
	"github.com/hamonn/ghostlink/internal/storage"
	"github.com/pion/stun/v3"
	"github.com/quic-go/quic-go"
	"net"
	"net/netip"
	"slices"
)

const testTimeout = 10 * time.Second

// node is one full GhostLink endpoint: identity + bbolt store + Transport.
type node struct {
	t      *testing.T
	id     *crypto.Identity
	dbPath string
	store  *storage.Store
	tr     *Transport
	events chan Event
	mutate func(*Config)
}

func newNode(t *testing.T) *node {
	t.Helper()
	id, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	n := &node{t: t, id: id, dbPath: filepath.Join(t.TempDir(), "ghostlink.db")}
	n.start("127.0.0.1:0")
	return n
}

func (n *node) start(listen string) {
	n.t.Helper()
	store, err := storage.Open(n.dbPath)
	if err != nil {
		n.t.Fatal(err)
	}
	cfg := Config{
		Identity:         n.id,
		Peers:            store.Peers,
		ListenAddr:       listen,
		Logger:           slog.New(slog.DiscardHandler),
		HandshakeTimeout: 5 * time.Second,
		AuthGrace:        300 * time.Millisecond,
		ReconnectMin:     50 * time.Millisecond,
		ReconnectMax:     200 * time.Millisecond,
	}
	if n.mutate != nil {
		n.mutate(&cfg)
	}
	tr, err := New(cfg)
	if err != nil {
		_ = store.Close()
		n.t.Fatalf("New() error = %v", err)
	}
	n.store, n.tr = store, tr
	n.events = make(chan Event, 64)
	go func(src <-chan Event, dst chan<- Event) {
		for ev := range src {
			dst <- ev
		}
		close(dst)
	}(tr.Events(), n.events)
	n.t.Cleanup(n.stop)
}

func (n *node) stop() {
	if n.tr == nil {
		return
	}
	if err := n.tr.Close(); err != nil {
		n.t.Errorf("Transport.Close() error = %v", err)
	}
	for range n.events { // drain until the forwarder exits
	}
	if err := n.store.Close(); err != nil {
		n.t.Errorf("store.Close() error = %v", err)
	}
	n.tr = nil
}

func (n *node) waitEvent(kind EventKind) Event {
	n.t.Helper()
	timeout := time.After(testTimeout)
	for {
		select {
		case ev, ok := <-n.events:
			if !ok {
				n.t.Fatalf("event stream closed while waiting for %v", kind)
			}
			if ev.Kind == kind {
				return ev
			}
		case <-timeout:
			n.t.Fatalf("timed out waiting for %v", kind)
		}
	}
}

func testCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), testTimeout)
	t.Cleanup(cancel)
	return ctx
}

// pairAndVerify dials a -> b, checks both sides start Unverified with the
// same SAS, confirms on both sides and waits for Authenticated.
func pairAndVerify(t *testing.T, a, b *node) (as, bs *Session) {
	t.Helper()
	if _, err := a.tr.Dial(testCtx(t), b.tr.Addr()); err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	ap, bp := a.waitEvent(EventPeerPending), b.waitEvent(EventPeerPending)
	if ap.SAS != bp.SAS {
		t.Fatalf("SAS mismatch: %v vs %v", ap.SAS, bp.SAS)
	}
	if err := ap.Session.ConfirmSAS("bob"); err != nil {
		t.Fatal(err)
	}
	if err := bp.Session.ConfirmSAS("alice"); err != nil {
		t.Fatal(err)
	}
	a.waitEvent(EventPeerAuthenticated)
	b.waitEvent(EventPeerAuthenticated)
	return ap.Session, bp.Session
}

func TestTransportsPairOverQUICAndNoise(t *testing.T) {
	// Arrange
	a, b := newNode(t), newNode(t)

	// Act
	sess, err := a.tr.Dial(testCtx(t), b.tr.Addr())
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	ap, bp := a.waitEvent(EventPeerPending), b.waitEvent(EventPeerPending)

	// Assert
	if ap.Peer != b.id.NodeID() || bp.Peer != a.id.NodeID() {
		t.Fatal("peers learned the wrong NodeIDs")
	}
	if ap.SAS != bp.SAS {
		t.Fatalf("SAS differs: %v vs %v", ap.SAS, bp.SAS)
	}
	if sess.State() != StateUnverified || bp.Session.State() != StateUnverified {
		t.Fatalf("states = %v/%v, want Unverified", sess.State(), bp.Session.State())
	}
	if sess.PeerKey() != b.id.NoisePublic {
		t.Fatal("session reports the wrong peer key")
	}
}

func TestUnverifiedSessionBlocksApplicationStreams(t *testing.T) {
	// Arrange
	a, b := newNode(t), newNode(t)
	sess, err := a.tr.Dial(testCtx(t), b.tr.Addr())
	if err != nil {
		t.Fatal(err)
	}
	a.waitEvent(EventPeerPending)
	b.waitEvent(EventPeerPending)

	// Act / Assert 1: the API refuses locally.
	if _, err := sess.OpenStream(testCtx(t), StreamChat); !errors.Is(err, ErrUnverified) {
		t.Fatalf("OpenStream() error = %v, want ErrUnverified", err)
	}

	// Act / Assert 2: a peer bypassing the API gets its stream reset.
	raw, err := sess.conn.OpenStreamSync(testCtx(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Write([]byte{byte(StreamChat)}); err != nil {
		t.Fatal(err)
	}
	_ = raw.SetReadDeadline(time.Now().Add(testTimeout))
	_, err = raw.Read(make([]byte, 1))
	var serr *quic.StreamError
	if !errors.As(err, &serr) || serr.ErrorCode != StreamErrUnauthorized || !serr.Remote {
		t.Fatalf("raw stream read error = %v, want remote reset with StreamErrUnauthorized", err)
	}
}

func TestChatFlowsAfterSASConfirmationAndPeerIsPersisted(t *testing.T) {
	// Arrange
	a, b := newNode(t), newNode(t)
	as, bs := pairAndVerify(t, a, b)
	text := "hello over ghostlink"

	// Act: a -> b ChatText, b -> a ChatAck on the same stream.
	errc := make(chan error, 1)
	go func() { errc <- serveOneChat(testCtx(t), bs) }()
	st, err := as.OpenStream(testCtx(t), StreamChat)
	if err != nil {
		t.Fatalf("OpenStream() error = %v", err)
	}
	defer st.Close()
	msg := protocol.ChatText{ID: protocol.ID{1}, SentAtUnixMs: time.Now().UnixMilli(), Text: text}
	payload, _ := protocol.Marshal(&msg)
	if err := st.WriteFrame(protocol.Frame{Type: protocol.MsgChatText, Payload: payload}); err != nil {
		t.Fatal(err)
	}
	fr, err := st.ReadFrame()

	// Assert
	if err != nil {
		t.Fatalf("ReadFrame() error = %v", err)
	}
	if werr := <-errc; werr != nil {
		t.Fatalf("receiver error = %v", werr)
	}
	var ack protocol.ChatAck
	if fr.Type != protocol.MsgChatAck || protocol.Unmarshal(fr.Payload, &ack) != nil || ack.ID != msg.ID {
		t.Fatalf("got %v frame, want ChatAck for %x", fr.Type, msg.ID)
	}
	if as.State() != StateAuthenticated || bs.State() != StateAuthenticated {
		t.Fatal("sessions are not Authenticated")
	}

	// Assert persistence: both sides stored each other in bbolt and it
	// survives reopening the database file.
	a.stop()
	b.stop()
	for _, n := range []struct {
		node *node
		peer crypto.NodeID
	}{{a, b.id.NodeID()}, {b, a.id.NodeID()}} {
		s, err := storage.Open(n.node.dbPath)
		if err != nil {
			t.Fatal(err)
		}
		p, err := s.Peers.Get(n.peer)
		_ = s.Close()
		if err != nil {
			t.Fatalf("trusted peer missing from bbolt after restart: %v", err)
		}
		if len(p.Endpoints) == 0 || p.VerifiedAt.IsZero() {
			t.Fatalf("stored peer incomplete: %+v", p)
		}
	}
}

// serveOneChat accepts one chat stream, reads a ChatText and acknowledges it.
func serveOneChat(ctx context.Context, s *Session) error {
	st, err := s.AcceptStream(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	if st.Kind != StreamChat {
		return errors.New("accepted stream is not a chat stream")
	}
	fr, err := st.ReadFrame()
	if err != nil {
		return err
	}
	var msg protocol.ChatText
	if err := protocol.Unmarshal(fr.Payload, &msg); err != nil {
		return err
	}
	ack, _ := protocol.Marshal(&protocol.ChatAck{ID: msg.ID})
	// The deferred Close sends FIN after the queued ack; QUIC still delivers it.
	return st.WriteFrame(protocol.Frame{Type: protocol.MsgChatAck, Payload: ack})
}

func TestTrustedPeerReconnectsAndAuthenticatesWithoutSAS(t *testing.T) {
	// Arrange
	a, b := newNode(t), newNode(t)
	pairAndVerify(t, a, b)
	bAddr := b.tr.Addr()

	// Act: restart b on the same port; a's reconnect loop must find it.
	b.stop()
	a.waitEvent(EventPeerDisconnected)
	b.start(bAddr.String())

	// Assert: both sides authenticate directly, no PeerPending.
	ev := a.waitEvent(EventPeerAuthenticated)
	if ev.Peer != b.id.NodeID() {
		t.Fatal("reconnected to the wrong peer")
	}
	b.waitEvent(EventPeerAuthenticated)
}

func TestSimultaneousDialsConvergeOnOneConnection(t *testing.T) {
	for i := range 5 {
		// Arrange
		a, b := newNode(t), newNode(t)
		pairAndVerify(t, a, b)
		for _, s := range []*Session{mustSession(t, a, b), mustSession(t, b, a)} {
			_ = s.Close()
		}
		a.waitEvent(EventPeerDisconnected)
		b.waitEvent(EventPeerDisconnected)

		// Act: both sides dial each other at once.
		var wg sync.WaitGroup
		wg.Go(func() { _, _ = a.tr.Dial(testCtx(t), b.tr.Addr()) })
		wg.Go(func() { _, _ = b.tr.Dial(testCtx(t), a.tr.Addr()) })
		wg.Wait()

		// Assert: eventually exactly one shared connection survives.
		deadline := time.Now().Add(testTimeout)
		for {
			sa, okA := a.tr.Session(b.id.NodeID())
			sb, okB := b.tr.Session(a.id.NodeID())
			if okA && okB && string(sa.key.hash) == string(sb.key.hash) &&
				sa.State() == StateAuthenticated && sb.State() == StateAuthenticated {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("iteration %d: peers did not converge on one connection", i)
			}
			time.Sleep(20 * time.Millisecond)
		}
		a.stop()
		b.stop()
	}
}

func mustSession(t *testing.T, n, peer *node) *Session {
	t.Helper()
	s, ok := n.tr.Session(peer.id.NodeID())
	if !ok {
		t.Fatal("no session for peer")
	}
	return s
}

func TestDialSelfIsRejected(t *testing.T) {
	a := newNode(t)

	_, err := a.tr.Dial(testCtx(t), a.tr.Addr())

	if !errors.Is(err, ErrSelfConnect) {
		t.Fatalf("Dial(self) error = %v, want ErrSelfConnect", err)
	}
}

func TestRejectSASClosesSessionOnBothSides(t *testing.T) {
	a, b := newNode(t), newNode(t)
	if _, err := a.tr.Dial(testCtx(t), b.tr.Addr()); err != nil {
		t.Fatal(err)
	}
	bp := b.waitEvent(EventPeerPending)
	a.waitEvent(EventPeerPending)

	if err := bp.Session.RejectSAS(); err != nil {
		t.Fatal(err)
	}

	a.waitEvent(EventPeerDisconnected)
	if _, err := b.store.Peers.Get(a.id.NodeID()); !errors.Is(err, storage.ErrNotFound) {
		t.Fatal("rejected peer was stored as trusted")
	}
}

func TestNewValidatesConfig(t *testing.T) {
	store := storage.OpenMemory()
	id, _ := crypto.GenerateIdentity(nil)
	tests := []struct {
		name string
		cfg  Config
	}{
		{"no identity", Config{Peers: store.Peers}},
		{"no peer store", Config{Identity: id}},
		{"bad listen address", Config{Identity: id, Peers: store.Peers, ListenAddr: "not-an-addr"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tr, err := New(tt.cfg); err == nil {
				_ = tr.Close()
				t.Fatal("New() accepted an invalid config")
			}
		})
	}
}

func TestDialAfterCloseFails(t *testing.T) {
	a, b := newNode(t), newNode(t)
	addr := b.tr.Addr()
	tr := a.tr
	a.stop()

	if _, err := tr.Dial(testCtx(t), addr); !errors.Is(err, ErrClosed) {
		t.Fatalf("Dial() after Close error = %v, want ErrClosed", err)
	}
	if err := tr.Close(); err != nil {
		t.Fatalf("second Close() error = %v", err)
	}
}

func TestOnAuthenticatedHookRunsForEverySessionOnBothSides(t *testing.T) {
	hooked := func() (*node, chan *Session) {
		ch := make(chan *Session, 4)
		id, err := crypto.GenerateIdentity(nil)
		if err != nil {
			t.Fatal(err)
		}
		n := &node{t: t, id: id, dbPath: filepath.Join(t.TempDir(), "ghostlink.db")}
		n.mutate = func(c *Config) { c.OnAuthenticated = func(s *Session) { ch <- s } }
		n.start("127.0.0.1:0")
		return n, ch
	}
	a, aHook := hooked()
	b, bHook := hooked()

	pairAndVerify(t, a, b)

	for name, tc := range map[string]struct {
		ch   chan *Session
		peer *node
	}{"a": {aHook, b}, "b": {bHook, a}} {
		select {
		case s := <-tc.ch:
			if s.Peer() != tc.peer.id.NodeID() || s.State() != StateAuthenticated {
				t.Errorf("%s hook got %v in state %v", name, s.Peer(), s.State())
			}
		case <-time.After(testTimeout):
			t.Fatalf("%s: OnAuthenticated not called", name)
		}
	}
}

func peerEndpoints(t *testing.T, n *node, peer crypto.NodeID) []string {
	t.Helper()
	p, err := n.store.Peers.Get(peer)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(p.Endpoints))
	for _, e := range p.Endpoints {
		out = append(out, e.String())
	}
	return out
}

func containsAll(have []string, want ...string) bool {
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

func TestAdvertisedEndpointsReachTrustedPeers(t *testing.T) {
	a, b := newNode(t), newNode(t)
	a.tr.SetAdvertised([]netip.AddrPort{
		netip.MustParseAddrPort("203.0.113.7:5000"),
		netip.MustParseAddrPort("192.168.1.9:5000"),
		netip.MustParseAddrPort("127.0.0.1:5000"), // never shared: not reachable for anyone else
		netip.MustParseAddrPort("224.0.0.1:5000"),
	})

	pairAndVerify(t, a, b)

	waitUntil(t, func() bool {
		return containsAll(peerEndpoints(t, b, a.id.NodeID()), "203.0.113.7:5000", "192.168.1.9:5000")
	})
	if got := peerEndpoints(t, b, a.id.NodeID()); slices.Contains(got, "127.0.0.1:5000") || slices.Contains(got, "224.0.0.1:5000") {
		t.Fatalf("unusable endpoints stored: %v", got)
	}

	a.tr.SetAdvertised([]netip.AddrPort{netip.MustParseAddrPort("198.51.100.20:6000")}) // the public address changed
	waitUntil(t, func() bool { return containsAll(peerEndpoints(t, b, a.id.NodeID()), "198.51.100.20:6000") })
}

func waitUntil(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(testTimeout)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDiscoverPublicAddrUsesTheTransportSocket(t *testing.T) {
	a := newNode(t)
	mapped := netip.MustParseAddrPort("203.0.113.5:40000")
	server := stunServer(t, mapped)

	got, err := a.tr.DiscoverPublic(testCtx(t), []string{server.String()})

	if err != nil || got != mapped {
		t.Fatalf("DiscoverPublic() = %v, %v; want %v", got, err, mapped)
	}
}

// stunServer answers Binding requests with mapped.
func stunServer(t *testing.T, mapped netip.AddrPort) netip.AddrPort {
	t.Helper()
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
			if req.Decode() != nil || req.Type != stun.BindingRequest {
				continue
			}
			resp, err := stun.Build(stun.NewTransactionIDSetter(req.TransactionID), stun.BindingSuccess,
				&stun.XORMappedAddress{IP: mapped.Addr().AsSlice(), Port: int(mapped.Port())})
			if err == nil {
				_, _ = conn.WriteToUDP(resp.Raw, from)
			}
		}
	}()
	t.Cleanup(func() { _ = conn.Close(); <-done })
	return netip.MustParseAddrPort(conn.LocalAddr().String())
}

func TestEndpointsFromTheSecondConfirmerAreKept(t *testing.T) {
	a, b := newNode(t), newNode(t)
	// pairAndVerify confirms on a first, so b authenticates second and its
	// endpoints reach a while a is still verifying.
	b.tr.SetAdvertised([]netip.AddrPort{netip.MustParseAddrPort("203.0.113.44:7000")})

	pairAndVerify(t, a, b)

	waitUntil(t, func() bool { return containsAll(peerEndpoints(t, a, b.id.NodeID()), "203.0.113.44:7000") })
}

func TestAcceptEndpoint(t *testing.T) {
	tests := []struct {
		addr  string
		local bool
		want  bool
	}{
		{"203.0.113.7:5000", false, true},
		{"192.168.1.9:5000", true, true},
		{"192.168.1.9:5000", false, false}, // a remote peer's LAN address is not ours to dial
		{"203.0.113.7:22", false, false},
		{"[2001:db8::1%eth0]:5000", false, false},
		{"100.64.0.1:5000", false, false},
		{"8.8.8.255:5000", false, false},
		{"127.0.0.1:5000", true, false},
	}
	for _, tt := range tests {
		if got := acceptEndpoint(netip.MustParseAddrPort(tt.addr), tt.local); got != tt.want {
			t.Errorf("acceptEndpoint(%s, local=%v) = %v, want %v", tt.addr, tt.local, got, tt.want)
		}
	}
}
