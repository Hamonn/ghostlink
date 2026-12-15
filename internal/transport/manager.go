package transport

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/storage"
)

// maxCandidates bounds unverified (mDNS-supplied) endpoints kept per peer.
const maxCandidates = 8

// dialFunc connects to a specific trusted peer at addr and returns a channel
// closed when that connection ends.
type dialFunc func(ctx context.Context, id crypto.NodeID, addr netip.AddrPort) (<-chan struct{}, error)

type managerConfig struct {
	peers      PeerStore
	dial       dialFunc
	after      func(time.Duration) <-chan time.Time
	now        func() time.Time
	newBackoff func() *backoff
	spawn      func(func())
	log        *slog.Logger

	stableAfter        time.Duration // a session living this long resets the backoff
	kickInterval       time.Duration // minimum spacing of out-of-band redials per peer
	maxUnverified      int
	maxUnverifiedPerIP int
}

// manager owns the NodeID -> Session registry (with duplicate-connection
// resolution and caps on unverified sessions) and one reconnect loop per
// trusted peer.
type manager struct {
	cfg managerConfig

	mu         sync.Mutex
	closed     bool
	sessions   map[crypto.NodeID]*Session
	loops      map[crypto.NodeID]chan struct{} // kick channel per running loop
	candidates map[crypto.NodeID][]netip.AddrPort
	lastKick   map[crypto.NodeID]time.Time
}

func newManager(cfg managerConfig) *manager {
	return &manager{
		cfg:        cfg,
		sessions:   make(map[crypto.NodeID]*Session),
		loops:      make(map[crypto.NodeID]chan struct{}),
		candidates: make(map[crypto.NodeID][]netip.AddrPort),
		lastKick:   make(map[crypto.NodeID]time.Time),
	}
}

// keepNew decides whether a new connection replaces the current one to the
// same peer. For a cross dial both ends agree to keep the connection dialled
// by the lower NodeID. When the same side dialled both, it only redials after
// it considers the old connection dead, so the newer one wins; this stops a
// stale survivor on the other end from blocking a legitimate reconnect.
func keepNew(newKey, cur connKey) bool {
	if newKey.dialer == cur.dialer {
		return true
	}
	return bytes.Compare(newKey.dialer[:], cur.dialer[:]) < 0
}

// register adds s, resolving duplicates and enforcing unverified-session
// caps. It returns the session that survives; a rejected s is terminated.
func (m *manager) register(s *Session) (*Session, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		s.terminate(ErrCodeShutdown, "shutting down")
		return nil, ErrClosed
	}
	cur, exists := m.sessions[s.peer]
	live := exists && !isDone(cur)
	if live && !keepNew(s.key, cur.key) {
		m.mu.Unlock()
		s.terminate(ErrCodeDuplicate, "duplicate connection")
		return cur, nil
	}
	if s.isUnverifiedStranger() && !m.admitUnverifiedLocked(s, cur) {
		m.mu.Unlock()
		s.terminate(ErrCodeBusy, "too many unverified peers")
		return nil, errBusy
	}
	m.sessions[s.peer] = s
	m.mu.Unlock()
	if live {
		cur.terminate(ErrCodeDuplicate, "duplicate connection")
	}
	return s, nil
}

// admitUnverifiedLocked must be called with m.mu held.
func (m *manager) admitUnverifiedLocked(s, replacing *Session) bool {
	total, sameIP := 0, 0
	for _, other := range m.sessions {
		if other == replacing || !other.isUnverifiedStranger() {
			continue
		}
		total++
		if other.remote.Addr() == s.remote.Addr() {
			sameIP++
		}
	}
	return total < m.cfg.maxUnverified && sameIP < m.cfg.maxUnverifiedPerIP
}

func isDone(s *Session) bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// remove drops s if it is the current session for its peer.
func (m *manager) remove(s *Session) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sessions[s.peer] != s {
		return false
	}
	delete(m.sessions, s.peer)
	return true
}

// authenticated lists the live authenticated sessions.
func (m *manager) authenticated() []*Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		if s.State() == StateAuthenticated {
			out = append(out, s)
		}
	}
	return out
}

func (m *manager) current(id crypto.NodeID) *Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[id]
	if s == nil || isDone(s) {
		return nil
	}
	return s
}

// shutdown refuses further registrations and hands back every live session.
func (m *manager) shutdown() []*Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	out := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, s)
	}
	clear(m.sessions)
	return out
}

// addCandidates remembers unverified endpoints in memory only (newest
// first). They are tried after the stored ones and never persisted; the
// transport persists an address only once a Noise-verified session runs on it.
func (m *manager) addCandidates(id crypto.NodeID, addrs []netip.AddrPort) {
	m.mu.Lock()
	defer m.mu.Unlock()
	merged := make([]netip.AddrPort, 0, maxCandidates)
	for _, ap := range slices.Concat(addrs, m.candidates[id]) {
		if len(merged) == maxCandidates {
			break
		}
		if ap.IsValid() && !slices.Contains(merged, ap) {
			merged = append(merged, ap)
		}
	}
	m.candidates[id] = merged
}

func (m *manager) candidatesFor(id crypto.NodeID) []netip.AddrPort {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.candidates[id])
}

// forget drops in-memory state for a peer whose trust was revoked.
func (m *manager) forget(id crypto.NodeID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.candidates, id)
	delete(m.lastKick, id)
}

// ensureLoop starts the reconnect loop for id unless one is running.
func (m *manager) ensureLoop(ctx context.Context, id crypto.NodeID) {
	m.mu.Lock()
	if _, running := m.loops[id]; running || m.closed {
		m.mu.Unlock()
		return
	}
	kick := make(chan struct{}, 1)
	m.loops[id] = kick
	m.mu.Unlock()

	m.cfg.spawn(func() {
		defer m.dropLoop(id, kick)
		m.runLoop(ctx, id, kick)
	})
}

func (m *manager) dropLoop(id crypto.NodeID, kick chan struct{}) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loops[id] == kick {
		delete(m.loops, id)
	}
}

// kickLoop makes a waiting loop retry now, at most once per kickInterval per
// peer, so repeated (possibly spoofed) announcements cannot force redials.
func (m *manager) kickLoop(id crypto.NodeID) {
	m.mu.Lock()
	kick := m.loops[id]
	now := m.cfg.now()
	if last, ok := m.lastKick[id]; kick == nil || (ok && now.Sub(last) < m.cfg.kickInterval) {
		m.mu.Unlock()
		return
	}
	m.lastKick[id] = now
	m.mu.Unlock()
	select {
	case kick <- struct{}{}:
	default:
	}
}

func (m *manager) runLoop(ctx context.Context, id crypto.NodeID, kick <-chan struct{}) {
	b := m.cfg.newBackoff()
	for {
		done, err := m.connect(ctx, id)
		switch {
		case ctx.Err() != nil:
			return
		case errors.Is(err, errUntrusted):
			return
		case err == nil:
			since := m.cfg.now()
			select {
			case <-done:
			case <-ctx.Done():
				return
			}
			if m.cfg.now().Sub(since) >= m.cfg.stableAfter {
				b.Reset()
			}
		default:
			m.cfg.log.Debug("reconnect failed", "peer", id.String(), "err", err)
		}
		// Always wait before redialling, even after a session ended, so a
		// peer that accepts and immediately drops us cannot cause a hot loop.
		select {
		case <-ctx.Done():
			return
		case <-m.cfg.after(b.Next()):
		case <-kick:
		}
	}
}

// connect returns the live session's Done channel, or dials the peer's stored
// endpoints and then in-memory candidates until one succeeds.
func (m *manager) connect(ctx context.Context, id crypto.NodeID) (<-chan struct{}, error) {
	if s := m.current(id); s != nil {
		return s.Done(), nil
	}
	p, err := m.cfg.peers.Get(id)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, errUntrusted
	}
	if err != nil {
		return nil, err
	}
	endpoints := slices.Clone(p.Endpoints)
	for _, c := range m.candidatesFor(id) {
		if !slices.Contains(endpoints, c) {
			endpoints = append(endpoints, c)
		}
	}
	if len(endpoints) == 0 {
		return nil, errNoEndpoints
	}
	errs := make([]error, 0, len(endpoints))
	for _, ep := range endpoints {
		done, err := m.cfg.dial(ctx, id, ep)
		if err == nil {
			return done, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}
