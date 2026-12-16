package transport

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/protocol"
	"github.com/hamonn/ghostlink/internal/storage"
	"github.com/quic-go/quic-go"
)

const (
	preambleTimeout = 5 * time.Second
	incomingBuffer  = 16
)

// State is the authorisation state of a session.
type State uint8

const (
	// StateUnverified: Noise succeeded, but at least one side has not
	// confirmed the SAS. Only Hello/PairConfirm on the control stream.
	StateUnverified State = iota + 1
	// StateAuthenticated: both sides trust each other; streams allowed.
	StateAuthenticated
	StateClosed
)

func (s State) String() string {
	switch s {
	case StateUnverified:
		return "Unverified"
	case StateAuthenticated:
		return "Authenticated"
	case StateClosed:
		return "Closed"
	}
	return fmt.Sprintf("State(%d)", uint8(s))
}

// connKey identifies a connection identically on both of its ends.
type connKey struct {
	dialer crypto.NodeID // NodeID of the side that opened the connection
	hash   []byte        // Noise handshake hash
}

// Session is one Noise-authenticated QUIC connection to a peer.
type Session struct {
	t       *Transport
	conn    *quic.Conn
	control *protocol.FrameReadWriter
	peer    crypto.NodeID
	peerKey [crypto.KeySize]byte
	sas     crypto.SAS
	key     connKey
	remote  netip.AddrPort

	mu             sync.Mutex
	state          State
	localTrust     bool     // we have the peer in trusted_peers
	remoteTrust    bool     // the peer told us it trusts us
	confirmSent    bool     // the peer has been told we trust it (Hello or PairConfirm)
	earlyEndpoints []string // endpoints received before authentication

	authCh    chan struct{} // closed on Authenticated
	done      chan struct{} // closed on termination
	closeOnce sync.Once
	incoming  chan *Stream
}

func newSession(t *Transport, conn *quic.Conn, control *protocol.FrameReadWriter,
	peerKey [crypto.KeySize]byte, sas crypto.SAS, key connKey) *Session {
	return &Session{
		t:        t,
		conn:     conn,
		control:  control,
		peer:     crypto.NodeIDFromPublicKey(peerKey),
		peerKey:  peerKey,
		sas:      sas,
		key:      key,
		remote:   addrPortOf(conn.RemoteAddr()),
		state:    StateUnverified,
		authCh:   make(chan struct{}),
		done:     make(chan struct{}),
		incoming: make(chan *Stream, incomingBuffer),
	}
}

func addrPortOf(a net.Addr) netip.AddrPort {
	if u, ok := a.(*net.UDPAddr); ok {
		ap := u.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return netip.AddrPort{}
}

// Peer returns the peer's authenticated NodeID.
func (s *Session) Peer() crypto.NodeID { return s.peer }

// PeerKey returns the peer's authenticated static Noise key.
func (s *Session) PeerKey() [crypto.KeySize]byte { return s.peerKey }

// SAS returns the short authentication string to compare out of band.
func (s *Session) SAS() crypto.SAS { return s.sas }

// RemoteAddr returns the peer's UDP address.
func (s *Session) RemoteAddr() netip.AddrPort { return s.remote }

// Outgoing reports whether this node opened the connection. Of two
// connections between the same nodes, the one opened by the lower node ID
// survives (see keepNew).
func (s *Session) Outgoing() bool { return s.key.dialer == s.t.self }

// Done is closed when the session ends.
func (s *Session) Done() <-chan struct{} { return s.done }

// Authenticated is closed once the session reaches StateAuthenticated.
func (s *Session) Authenticated() <-chan struct{} { return s.authCh }

// State returns the current state.
func (s *Session) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

// loadTrust records whether the peer is already trusted. It runs before the
// session is registered (the manager caps untrusted sessions).
func (s *Session) loadTrust() {
	trusted := s.trustedLocally()
	s.mu.Lock()
	s.localTrust = trusted
	s.mu.Unlock()
}

// isUnverifiedStranger reports an untrusted session still awaiting the SAS.
func (s *Session) isUnverifiedStranger() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.localTrust && s.state == StateUnverified
}

// start announces our trust in the peer and launches the session loops.
func (s *Session) start() error {
	s.mu.Lock()
	trusted := s.localTrust
	s.mu.Unlock()

	if err := s.send(protocol.MsgHello, &protocol.Hello{Trusted: trusted}); err != nil {
		return err
	}
	s.mu.Lock()
	s.confirmSent = trusted
	s.mu.Unlock()
	if trusted && s.remote.IsValid() {
		if err := s.t.cfg.Peers.Touch(s.peer, time.Now(), []netip.AddrPort{s.remote}); err != nil {
			s.t.log.Warn("record peer contact", "peer", s.peer.String(), "err", err)
		}
	}
	s.t.spawn(s.controlLoop)
	s.t.spawn(s.acceptLoop)
	s.t.spawn(s.verifyDeadline)
	s.t.log.Info("peer connected", "peer", s.peer.String(), "remote", s.remote, "trusted", trusted)
	if !trusted {
		s.t.emit(Event{Kind: EventPeerPending, Peer: s.peer, SAS: s.sas, Session: s})
	}
	return nil
}

// verifyDeadline closes a session that does not reach Authenticated within
// VerifyTimeout, so unverified peers cannot hold resources indefinitely.
func (s *Session) verifyDeadline() {
	timer := time.NewTimer(s.t.cfg.VerifyTimeout)
	defer timer.Stop()
	select {
	case <-s.authCh:
	case <-s.done:
	case <-timer.C:
		s.t.log.Info("peer not verified in time", "peer", s.peer.String())
		s.terminate(ErrCodeTimeout, "verification timeout")
	}
}

func (s *Session) trustedLocally() bool {
	p, err := s.t.cfg.Peers.Get(s.peer)
	return err == nil && p.PublicKey == s.peerKey
}

func (s *Session) send(t protocol.MsgType, v any) error {
	payload, err := protocol.Marshal(v)
	if err != nil {
		return err
	}
	if err := s.control.WriteFrame(protocol.Frame{Type: t, Payload: payload}); err != nil {
		return fmt.Errorf("transport: send %v: %w", t, err)
	}
	return nil
}

func (s *Session) controlLoop() {
	for {
		fr, err := s.control.ReadFrame()
		if err != nil {
			s.terminate(ErrCodeProtocol, "control stream closed")
			return
		}
		if err := s.handleControl(fr); err != nil {
			s.t.log.Warn("control protocol violation", "peer", s.peer.String(), "err", err)
			s.terminate(ErrCodeProtocol, "protocol violation")
			return
		}
	}
}

func (s *Session) handleControl(fr protocol.Frame) error {
	switch fr.Type {
	case protocol.MsgHello:
		var h protocol.Hello
		if err := protocol.Unmarshal(fr.Payload, &h); err != nil {
			return err
		}
		if h.Trusted {
			s.markRemoteTrust()
		}
	case protocol.MsgPairConfirm:
		var pc protocol.PairConfirm
		if err := protocol.Unmarshal(fr.Payload, &pc); err != nil {
			return err
		}
		s.markRemoteTrust()
	case protocol.MsgEndpoints:
		return s.handleEndpoints(fr)
	default:
		return fmt.Errorf("%w: %v on control stream", errProtocol, fr.Type)
	}
	return nil
}

func (s *Session) markRemoteTrust() {
	s.mu.Lock()
	s.remoteTrust = true
	authed := s.tryAuthenticateLocked()
	s.mu.Unlock()
	if authed {
		s.onAuthenticated()
	}
}

// tryAuthenticateLocked must be called with s.mu held.
func (s *Session) tryAuthenticateLocked() bool {
	if s.state != StateUnverified || !s.localTrust || !s.remoteTrust {
		return false
	}
	s.state = StateAuthenticated
	close(s.authCh)
	return true
}

func (s *Session) onAuthenticated() {
	s.t.log.Info("peer authenticated", "peer", s.peer.String())
	if hook := s.t.cfg.OnAuthenticated; hook != nil {
		hook(s)
	}
	s.t.emit(Event{Kind: EventPeerAuthenticated, Peer: s.peer, Session: s})
	s.t.mgr.ensureLoop(s.t.ctx, s.peer)
	s.sendEndpoints()
	s.applyPendingEndpoints()
}

// ConfirmSAS records that the user verified the SAS: the peer is stored in
// trusted_peers and told that we trust it. Idempotent: a call after a failed
// PairConfirm send retries the send.
func (s *Session) ConfirmSAS(alias string) error {
	s.mu.Lock()
	state, trusted, sent := s.state, s.localTrust, s.confirmSent
	s.mu.Unlock()
	if state == StateClosed {
		return ErrSessionClosed
	}
	if sent {
		return nil
	}

	if !trusted {
		now := time.Now()
		p := storage.Peer{NodeID: s.peer, PublicKey: s.peerKey, Alias: alias, VerifiedAt: now, LastSeen: now}
		if s.remote.IsValid() {
			p.Endpoints = []netip.AddrPort{s.remote}
		}
		if err := s.t.cfg.Peers.Put(p); err != nil {
			return fmt.Errorf("transport: store trusted peer: %w", err)
		}
	}
	s.mu.Lock()
	s.localTrust = true
	authed := s.tryAuthenticateLocked()
	s.mu.Unlock()
	if authed {
		s.onAuthenticated()
	}

	if err := s.send(protocol.MsgPairConfirm, &protocol.PairConfirm{}); err != nil {
		return err
	}
	s.mu.Lock()
	s.confirmSent = true
	s.mu.Unlock()
	return nil
}

// RejectSAS closes the session because the user saw mismatching SAS values.
func (s *Session) RejectSAS() error {
	s.t.log.Warn("SAS rejected by user", "peer", s.peer.String())
	s.terminate(ErrCodeRejected, "SAS rejected")
	return nil
}

// OpenStream opens an application stream. It fails with ErrUnverified until
// both sides have confirmed the SAS.
func (s *Session) OpenStream(ctx context.Context, kind StreamKind) (*Stream, error) {
	if !kind.valid() {
		return nil, fmt.Errorf("transport: invalid stream kind %v", kind)
	}
	switch s.State() {
	case StateClosed:
		return nil, ErrSessionClosed
	case StateUnverified:
		return nil, ErrUnverified
	}
	st, err := s.conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, fmt.Errorf("transport: open %v stream: %w", kind, err)
	}
	if _, err := st.Write([]byte{byte(kind)}); err != nil {
		rejectStream(st, StreamErrClosed)
		return nil, fmt.Errorf("transport: open %v stream: %w", kind, err)
	}
	return newStream(kind, st), nil
}

// AcceptStream returns the next application stream opened by the peer.
func (s *Session) AcceptStream(ctx context.Context) (*Stream, error) {
	select {
	case st := <-s.incoming:
		return st, nil
	case <-s.done:
		return nil, ErrSessionClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Session) acceptLoop() {
	for {
		st, err := s.conn.AcceptStream(s.t.ctx)
		if err != nil {
			return
		}
		s.t.spawn(func() { s.admit(st) })
	}
}

// admit lets a peer-opened stream through only once the session is
// Authenticated. A short grace period covers the race where the peer's
// PairConfirm (control stream) arrives after its first app stream.
func (s *Session) admit(st *quic.Stream) {
	grace := time.NewTimer(s.t.cfg.AuthGrace)
	defer grace.Stop()
	select {
	case <-s.authCh:
	case <-grace.C:
		s.t.log.Warn("rejected stream from unverified peer", "peer", s.peer.String())
		rejectStream(st, StreamErrUnauthorized)
		return
	case <-s.done:
		rejectStream(st, StreamErrClosed)
		return
	}

	var kind [1]byte
	_ = st.SetReadDeadline(time.Now().Add(preambleTimeout))
	if _, err := io.ReadFull(st, kind[:]); err != nil || !StreamKind(kind[0]).valid() {
		rejectStream(st, StreamErrBadKind)
		return
	}
	_ = st.SetReadDeadline(time.Time{})

	select {
	case s.incoming <- newStream(StreamKind(kind[0]), st):
	case <-s.done:
		rejectStream(st, StreamErrClosed)
	}
}

// Close ends the session.
func (s *Session) Close() error {
	s.terminate(ErrCodeNone, "closed")
	return nil
}

func (s *Session) terminate(code quic.ApplicationErrorCode, reason string) {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.state = StateClosed
		s.mu.Unlock()
		// Mark done before the (possibly slow) close so duplicate resolution
		// never mistakes a dying session for a live one.
		close(s.done)
		_ = s.conn.CloseWithError(code, reason)
		if s.t.mgr.remove(s) {
			s.t.log.Info("peer disconnected", "peer", s.peer.String(), "reason", reason)
			s.t.emit(Event{Kind: EventPeerDisconnected, Peer: s.peer, Session: s})
		}
	})
}
