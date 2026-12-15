package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/nat"
	"github.com/hamonn/ghostlink/internal/storage"
	"github.com/quic-go/quic-go"
)

const (
	defaultListenAddr         = "0.0.0.0:0"
	defaultHandshakeTimeout   = 10 * time.Second
	defaultAuthGrace          = 3 * time.Second
	defaultVerifyTimeout      = 60 * time.Second
	defaultReconnectMin       = time.Second
	defaultReconnectMax       = 60 * time.Second
	defaultMaxUnverified      = 16
	defaultMaxUnverifiedPerIP = 4

	maxPendingHandshakes      = 32
	maxPendingHandshakesPerIP = 4
	stableSessionAfter        = 30 * time.Second
	kickInterval              = 5 * time.Second
	eventBuffer               = 64
)

// PeerStore is the subset of storage.PeerStore the transport needs.
type PeerStore interface {
	Get(id crypto.NodeID) (storage.Peer, error)
	Put(p storage.Peer) error
	Delete(id crypto.NodeID) error
	List() ([]storage.Peer, error)
	Touch(id crypto.NodeID, lastSeen time.Time, endpoints []netip.AddrPort) error
}

// Config configures a Transport. Zero values select defaults.
type Config struct {
	Identity           *crypto.Identity
	Peers              PeerStore
	ListenAddr         string // default 0.0.0.0:0
	Logger             *slog.Logger
	HandshakeTimeout   time.Duration // QUIC dial + Noise; default 10s
	AuthGrace          time.Duration // wait for auth before rejecting a stream; default 3s
	VerifyTimeout      time.Duration // drop sessions not Authenticated by then; default 60s
	ReconnectMin       time.Duration // default 1s
	ReconnectMax       time.Duration // default 60s
	MaxUnverified      int           // concurrent untrusted sessions; default 16
	MaxUnverifiedPerIP int           // per remote IP; default 4

	// OnAuthenticated, if set, is called once per session as soon as it
	// becomes Authenticated, before the matching event is emitted. Unlike
	// Events it is never dropped, so work that must start for every
	// session (stream handlers) belongs here. It runs on a transport
	// goroutine and must not block.
	OnAuthenticated func(*Session)

	after  func(time.Duration) <-chan time.Time // test hook
	jitter func(time.Duration) time.Duration    // test hook
}

func (c Config) withDefaults() (Config, error) {
	if c.Identity == nil {
		return c, fmt.Errorf("%w: missing identity", ErrInvalidConfig)
	}
	if c.Peers == nil {
		return c, fmt.Errorf("%w: missing peer store", ErrInvalidConfig)
	}
	if c.ListenAddr == "" {
		c.ListenAddr = defaultListenAddr
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	c.HandshakeTimeout = orDefault(c.HandshakeTimeout, defaultHandshakeTimeout)
	c.AuthGrace = orDefault(c.AuthGrace, defaultAuthGrace)
	c.VerifyTimeout = orDefault(c.VerifyTimeout, defaultVerifyTimeout)
	c.ReconnectMin = orDefault(c.ReconnectMin, defaultReconnectMin)
	c.ReconnectMax = orDefault(c.ReconnectMax, defaultReconnectMax)
	c.MaxUnverified = orDefault(c.MaxUnverified, defaultMaxUnverified)
	c.MaxUnverifiedPerIP = orDefault(c.MaxUnverifiedPerIP, defaultMaxUnverifiedPerIP)
	if c.ReconnectMax < c.ReconnectMin {
		return c, fmt.Errorf("%w: ReconnectMax < ReconnectMin", ErrInvalidConfig)
	}
	if c.after == nil {
		c.after = time.After
	}
	if c.jitter == nil {
		c.jitter = defaultJitter
	}
	return c, nil
}

func orDefault[T time.Duration | int](v, def T) T {
	if v <= 0 {
		return def
	}
	return v
}

// EventKind classifies an Event.
type EventKind uint8

const (
	// EventPeerPending: a Noise-authenticated but untrusted peer connected;
	// show Event.SAS and call Session.ConfirmSAS or RejectSAS.
	EventPeerPending EventKind = iota + 1
	EventPeerAuthenticated
	EventPeerDisconnected
)

func (k EventKind) String() string {
	switch k {
	case EventPeerPending:
		return "PeerPending"
	case EventPeerAuthenticated:
		return "PeerAuthenticated"
	case EventPeerDisconnected:
		return "PeerDisconnected"
	}
	return fmt.Sprintf("EventKind(%d)", uint8(k))
}

// Event reports session lifecycle changes.
type Event struct {
	Kind    EventKind
	Peer    crypto.NodeID
	SAS     crypto.SAS // set for EventPeerPending
	Session *Session
}

// handshakeLimiter bounds concurrent inbound handshakes globally and per IP.
type handshakeLimiter struct {
	mu    sync.Mutex
	total int
	perIP map[netip.Addr]int
}

func (l *handshakeLimiter) acquire(ip netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxPendingHandshakes || l.perIP[ip] >= maxPendingHandshakesPerIP {
		return false
	}
	l.total++
	l.perIP[ip]++
	return true
}

func (l *handshakeLimiter) release(ip netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.perIP[ip]--; l.perIP[ip] <= 0 {
		delete(l.perIP, ip)
	}
}

// Transport listens and dials on a single UDP socket, so outbound
// connections originate from the advertised port.
type Transport struct {
	cfg       Config
	self      crypto.NodeID
	log       *slog.Logger
	udp       *net.UDPConn
	qt        *quic.Transport
	ln        *quic.Listener
	clientTLS *tls.Config
	mgr       *manager
	pending   handshakeLimiter
	stun      *nat.Client

	advMu      sync.RWMutex
	advertised []netip.AddrPort // where we can be reached (LAN + public)

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	lifeMu       sync.RWMutex
	closing      bool
	eventsClosed bool
	events       chan Event

	closeOnce sync.Once
	closeErr  error
}

// New binds the UDP socket, starts listening and starts reconnect loops for
// every trusted peer with known endpoints.
func New(cfg Config) (*Transport, error) {
	cfg, err := cfg.withDefaults()
	if err != nil {
		return nil, err
	}
	laddr, err := net.ResolveUDPAddr("udp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("%w: listen address: %w", ErrInvalidConfig, err)
	}
	serverTLS, clientTLS, err := newTLSConfigs()
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenUDP("udp", laddr)
	if err != nil {
		return nil, fmt.Errorf("transport: listen %s: %w", cfg.ListenAddr, err)
	}
	qt := &quic.Transport{Conn: udp}
	ln, err := qt.Listen(serverTLS, quicConfig())
	if err != nil {
		_ = qt.Close()
		_ = udp.Close()
		return nil, fmt.Errorf("transport: quic listen: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t := &Transport{
		cfg: cfg, self: cfg.Identity.NodeID(), log: cfg.Logger,
		udp: udp, qt: qt, ln: ln, clientTLS: clientTLS,
		pending: handshakeLimiter{perIP: make(map[netip.Addr]int)},
		ctx:     ctx, cancel: cancel,
		events: make(chan Event, eventBuffer),
	}
	t.mgr = newManager(managerConfig{
		peers:              cfg.Peers,
		dial:               t.dialTrusted,
		after:              cfg.after,
		now:                time.Now,
		newBackoff:         func() *backoff { return newBackoff(cfg.ReconnectMin, cfg.ReconnectMax, cfg.jitter) },
		spawn:              t.spawn,
		log:                cfg.Logger,
		stableAfter:        stableSessionAfter,
		kickInterval:       kickInterval,
		maxUnverified:      cfg.MaxUnverified,
		maxUnverifiedPerIP: cfg.MaxUnverifiedPerIP,
	})
	t.stun = nat.NewClient(qt)
	t.spawn(t.readNonQUIC)
	t.spawn(t.acceptLoop)
	t.spawn(t.reconnectTrusted)
	t.log.Info("transport listening", "addr", t.Addr(), "node", t.self.String())
	return t, nil
}

// spawn runs f as a tracked goroutine unless the transport is closing.
func (t *Transport) spawn(f func()) {
	t.lifeMu.Lock()
	if t.closing {
		t.lifeMu.Unlock()
		return
	}
	t.wg.Add(1)
	t.lifeMu.Unlock()
	go func() {
		defer t.wg.Done()
		f()
	}()
}

// track registers a caller-owned operation (Dial) with the WaitGroup.
func (t *Transport) track() bool {
	t.lifeMu.Lock()
	defer t.lifeMu.Unlock()
	if t.closing {
		return false
	}
	t.wg.Add(1)
	return true
}

// emit never blocks: a slow consumer must not stall handshakes or session
// teardown. When the buffer is full the event is dropped (and logged); an
// unanswered pending peer simply times out and may reconnect.
func (t *Transport) emit(ev Event) {
	t.lifeMu.RLock()
	defer t.lifeMu.RUnlock()
	if t.eventsClosed {
		return
	}
	select {
	case t.events <- ev:
	default:
		t.log.Warn("event dropped: Events() consumer is too slow", "kind", ev.Kind, "peer", ev.Peer.String())
	}
}

// Addr returns the bound UDP address (the QUIC port to advertise).
func (t *Transport) Addr() netip.AddrPort { return addrPortOf(t.udp.LocalAddr()) }

// NodeID returns this node's NodeID.
func (t *Transport) NodeID() crypto.NodeID { return t.self }

// Events delivers lifecycle events and is closed by Close. Consumers should
// drain it promptly: events that do not fit the buffer are dropped.
func (t *Transport) Events() <-chan Event { return t.events }

// Session returns the live session to a peer, if any.
func (t *Transport) Session(id crypto.NodeID) (*Session, bool) {
	s := t.mgr.current(id)
	return s, s != nil
}

func (t *Transport) acceptLoop() {
	for {
		conn, err := t.ln.Accept(t.ctx)
		if err != nil {
			if t.ctx.Err() == nil {
				t.log.Error("accept failed", "err", err)
			}
			return
		}
		ip := addrPortOf(conn.RemoteAddr()).Addr()
		if !t.pending.acquire(ip) {
			_ = conn.CloseWithError(ErrCodeBusy, "too many pending handshakes")
			continue
		}
		t.spawn(func() { t.handleInbound(conn, ip) })
	}
}

func (t *Transport) handleInbound(conn *quic.Conn, ip netip.Addr) {
	s, err := t.secure(t.ctx, conn, crypto.RoleResponder)
	t.pending.release(ip) // the slot covers the handshake only, not the session
	if err != nil {
		t.log.Debug("inbound handshake failed", "remote", conn.RemoteAddr(), "err", err)
		return
	}
	if _, err := t.adopt(s); err != nil {
		t.log.Debug("inbound session dropped", "peer", s.peer.String(), "err", err)
	}
}

// Dial connects to addr and runs the handshake. If a connection to the same
// peer already exists, duplicate resolution may return that session instead.
func (t *Transport) Dial(ctx context.Context, addr netip.AddrPort) (*Session, error) {
	if !t.track() {
		return nil, ErrClosed
	}
	defer t.wg.Done()
	s, err := t.dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	return t.adopt(s)
}

func (t *Transport) dial(ctx context.Context, addr netip.AddrPort) (*Session, error) {
	ctx, cancel := context.WithTimeout(ctx, t.cfg.HandshakeTimeout)
	defer cancel()
	stop := context.AfterFunc(t.ctx, cancel)
	defer stop()

	t.punch(addr)
	conn, err := t.qt.Dial(ctx, net.UDPAddrFromAddrPort(addr), t.clientTLS, quicConfig())
	if err != nil {
		if t.ctx.Err() != nil {
			return nil, ErrClosed
		}
		return nil, fmt.Errorf("transport: dial %v: %w", addr, err)
	}
	return t.secure(ctx, conn, crypto.RoleInitiator)
}

// dialTrusted is the reconnect loop's dialer: the answering node must be the
// expected peer, so a spoofed mDNS record cannot surface a stranger.
func (t *Transport) dialTrusted(ctx context.Context, id crypto.NodeID, addr netip.AddrPort) (<-chan struct{}, error) {
	s, err := t.dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	if s.peer != id {
		s.terminate(ErrCodeUnexpectedPeer, "unexpected peer")
		return nil, fmt.Errorf("%w: %v answered for %v", ErrUnexpectedPeer, s.peer, id)
	}
	kept, err := t.adopt(s)
	if err != nil {
		return nil, err
	}
	return kept.Done(), nil
}

func (t *Transport) adopt(s *Session) (*Session, error) {
	s.loadTrust()
	kept, err := t.mgr.register(s)
	if err != nil || kept != s {
		return kept, err
	}
	if err := s.start(); err != nil {
		s.terminate(ErrCodeProtocol, "start failed")
		return nil, err
	}
	return s, nil
}

func (t *Transport) reconnectTrusted() {
	peers, err := t.cfg.Peers.List()
	if err != nil {
		t.log.Error("list trusted peers", "err", err)
		return
	}
	for _, p := range peers {
		if len(p.Endpoints) > 0 {
			t.mgr.ensureLoop(t.ctx, p.NodeID)
		}
	}
}

// AddEndpoints feeds candidate endpoints learned out of band (mDNS) for a
// peer. Only trusted peers are considered; the addresses are kept in memory
// and persisted only after a Noise-verified session runs on one of them.
func (t *Transport) AddEndpoints(id crypto.NodeID, addrs []netip.AddrPort) {
	if _, err := t.cfg.Peers.Get(id); err != nil {
		return
	}
	t.mgr.addCandidates(id, addrs)
	t.mgr.ensureLoop(t.ctx, id)
	t.mgr.kickLoop(id)
}

// RevokePeer removes a peer from trusted_peers and closes its live session.
func (t *Transport) RevokePeer(id crypto.NodeID) error {
	if err := t.cfg.Peers.Delete(id); err != nil {
		return fmt.Errorf("transport: revoke %v: %w", id, err)
	}
	t.mgr.forget(id)
	if s := t.mgr.current(id); s != nil {
		s.terminate(ErrCodeRejected, "trust revoked")
	}
	t.log.Info("peer trust revoked", "peer", id.String())
	return nil
}

// Close terminates all sessions, stops every goroutine and releases the
// socket. It is idempotent; Events() is closed when it returns.
func (t *Transport) Close() error {
	t.closeOnce.Do(func() {
		t.cancel()
		t.lifeMu.Lock()
		t.closing = true
		t.lifeMu.Unlock()

		for _, s := range t.mgr.shutdown() {
			s.terminate(ErrCodeShutdown, "shutting down")
		}
		lnErr := t.ln.Close()
		t.wg.Wait()
		qtErr := t.qt.Close()
		udpErr := t.udp.Close()
		if errors.Is(udpErr, net.ErrClosed) {
			udpErr = nil
		}
		t.closeErr = errors.Join(lnErr, qtErr, udpErr)

		t.lifeMu.Lock()
		t.eventsClosed = true
		close(t.events)
		t.lifeMu.Unlock()
	})
	return t.closeErr
}
