package clipboard

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/protocol"
)

// watchRetry spaces out restarts of a backend watcher that stopped.
const watchRetry = 5 * time.Second

// ErrProtocol reports a peer sending something that is not a valid
// clipboard update.
var ErrProtocol = errors.New("clipboard: protocol violation")

// Conn is a bidirectional frame stream (a transport.Stream).
type Conn interface {
	ReadFrame() (protocol.Frame, error)
	WriteFrame(fr protocol.Frame) error
	Close() error
}

// Opener opens an outgoing clipboard stream to a peer.
type Opener func(ctx context.Context) (Conn, error)

// EventKind classifies an Event.
type EventKind uint8

const (
	EventSent     EventKind = iota + 1 // a local copy was sent to Peer
	EventReceived                      // Peer's copy was put on our clipboard
)

// Event reports clipboard activity. It never carries the content.
type Event struct {
	Kind EventKind
	Peer crypto.NodeID
	MIME string
	Size int
}

// Config configures a Service.
type Config struct {
	Backend Backend
	Enabled bool        // initial state
	Notify  func(Event) // must not block
	Logger  *slog.Logger
}

// Service syncs the clipboard with peers.
type Service struct {
	backend Backend
	notify  func(Event)
	log     *slog.Logger
	toggled chan struct{}

	// writeMu serialises applying peers' items; minApply spaces them out so a
	// flooding peer cannot thrash the clipboard (its stream backs up instead).
	writeMu   sync.Mutex
	minApply  time.Duration
	lastApply time.Time

	mu      sync.Mutex
	enabled bool
	last    [32]byte // hash of the item last sent or applied (anti-loop)
	current Item     // latest local change
	version uint64   // bumps on every local change
	links   map[crypto.NodeID]map[chan struct{}]struct{}
}

const (
	defaultMinApply = 300 * time.Millisecond
	maxWatchRetry   = 5 * time.Minute
)

// New returns a Service. Call Watch to follow the local clipboard.
func New(cfg Config) *Service {
	s := &Service{
		backend: cfg.Backend, notify: cfg.Notify, log: cfg.Logger, enabled: cfg.Enabled,
		toggled: make(chan struct{}, 1), minApply: defaultMinApply,
		links: make(map[crypto.NodeID]map[chan struct{}]struct{}),
	}
	if s.notify == nil {
		s.notify = func(Event) {}
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	return s
}

// Backend names the clipboard backend in use.
func (s *Service) Backend() string { return s.backend.Name() }

// Enabled reports whether this device syncs its clipboard.
func (s *Service) Enabled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled
}

// SetEnabled turns syncing on or off. While off, the local clipboard is not
// even watched, and peers' updates are ignored.
func (s *Service) SetEnabled(on bool) {
	s.mu.Lock()
	changed := s.enabled != on
	s.enabled = on
	s.mu.Unlock()
	if changed {
		select {
		case s.toggled <- struct{}{}:
		default:
		}
	}
}

// Watch follows the local clipboard while syncing is enabled, until ctx
// ends.
func (s *Service) Watch(ctx context.Context) {
	for {
		var stop func()
		if s.Enabled() {
			stop = s.startWatcher(ctx)
		}
		select {
		case <-ctx.Done():
		case <-s.toggled:
		}
		if stop != nil {
			stop()
		}
		if ctx.Err() != nil {
			return
		}
	}
}

func (s *Service) startWatcher(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		delay, failures := watchRetry, 0
		for {
			items, err := s.backend.Watch(ctx)
			switch {
			case err != nil && ctx.Err() == nil:
				failures++
				if failures == 1 { // once, not every retry
					s.log.Warn("cannot watch the clipboard; retrying with backoff", "backend", s.backend.Name(), "err", err)
				}
			case err == nil:
				failures, delay = 0, watchRetry
				for it := range items {
					s.onLocal(it)
				}
			}
			select { // the watcher stopped on its own: retry later
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
			if failures > 0 {
				delay = min(delay*2, maxWatchRetry)
			}
		}
	}()
	return func() { cancel(); <-done }
}

// onLocal records a local clipboard change and wakes the peer links.
func (s *Service) onLocal(it Item) {
	if it.Sensitive {
		s.log.Debug("not syncing a clipboard item marked sensitive")
		return
	}
	if err := it.Validate(); err != nil {
		s.log.Debug("not syncing clipboard item", "mime", it.MIME, "size", len(it.Data))
		return
	}
	h := hashItem(it)
	s.mu.Lock()
	if !s.enabled || h == s.last { // an echo of what we just applied
		s.mu.Unlock()
		return
	}
	s.last, s.current = h, it
	s.version++
	links := make([]chan struct{}, 0)
	for _, set := range s.links {
		for ch := range set {
			links = append(links, ch)
		}
	}
	s.mu.Unlock()
	for _, ch := range links {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// Run sends local clipboard changes to peer for as long as ctx lasts (the
// session). Only changes made while linked are sent; the stream is opened on
// the first one and reopened after an error.
func (s *Service) Run(ctx context.Context, peer crypto.NodeID, open Opener) {
	wake := s.register(peer)
	defer s.unregister(peer, wake)
	s.mu.Lock()
	sent := s.version
	s.mu.Unlock()

	var conn Conn
	var stopClose func() bool
	closeConn := func() {
		if conn != nil {
			stopClose()
			_ = conn.Close()
			conn = nil
		}
	}
	defer closeConn()
	var seq uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
		}
		s.mu.Lock()
		it, version, on := s.current, s.version, s.enabled
		s.mu.Unlock()
		if version == sent {
			continue
		}
		sent = version
		if !on {
			continue
		}
		var err error
		for attempt := 0; attempt < 2; attempt++ { // one retry on a fresh stream
			if conn == nil {
				c, openErr := open(ctx)
				if openErr != nil {
					err = openErr
					break
				}
				conn, stopClose = c, context.AfterFunc(ctx, func() { _ = c.Close() })
			}
			if !s.Enabled() { // switched off while the stream was opening
				err = nil
				break
			}
			seq++
			if err = s.send(conn, seq, it); err == nil {
				s.notify(Event{Kind: EventSent, Peer: peer, MIME: it.MIME, Size: len(it.Data)})
				break
			}
			closeConn()
		}
		if err != nil {
			s.log.Debug("clipboard not sent", "peer", peer.String(), "err", err)
		}
	}
}

func (s *Service) send(conn Conn, seq uint64, it Item) error {
	payload, err := protocol.Marshal(&protocol.ClipSync{Seq: seq, MIME: it.MIME, Data: it.Data})
	if err != nil {
		return err
	}
	return conn.WriteFrame(protocol.Frame{Type: protocol.MsgClipSync, Flags: protocol.FlagZstd, Payload: payload})
}

// Serve applies the clipboard updates peer sends on an inbound stream until
// it ends (nil) or the peer misbehaves (ErrProtocol). Updates older than one
// already applied on this stream are dropped.
func (s *Service) Serve(ctx context.Context, peer crypto.NodeID, conn Conn) error {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer conn.Close()
	var lastSeq uint64
	for {
		fr, err := conn.ReadFrame()
		if err != nil {
			if isFrameViolation(err) {
				return fmt.Errorf("%w: %w", ErrProtocol, err)
			}
			return nil // the stream ended
		}
		if fr.Type != protocol.MsgClipSync {
			return fmt.Errorf("%w: unexpected %v on clipboard stream", ErrProtocol, fr.Type)
		}
		var m protocol.ClipSync
		if err := protocol.Unmarshal(fr.Payload, &m); err != nil {
			return fmt.Errorf("%w: %w", ErrProtocol, err)
		}
		it := Item{MIME: m.MIME, Data: m.Data}
		if err := it.Validate(); err != nil {
			return fmt.Errorf("%w: %w", ErrProtocol, err)
		}
		if m.Seq <= lastSeq {
			continue
		}
		lastSeq = m.Seq
		s.apply(ctx, peer, it)
	}
}

// isFrameViolation reports a malformed frame (as opposed to a stream that
// simply ended).
func isFrameViolation(err error) bool {
	for _, e := range []error{
		protocol.ErrShortHeader, protocol.ErrBadVersion, protocol.ErrUnknownType, protocol.ErrUnknownFlags,
		protocol.ErrFrameTooLarge, protocol.ErrDecompress, protocol.ErrDecompressedTooLarge,
	} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// apply puts a peer's item on the local clipboard, remembering it so the
// watcher's echo is not sent back out. Applies are serialised and spaced
// out; an item identical to the clipboard's is not written again.
func (s *Service) apply(ctx context.Context, peer crypto.NodeID, it Item) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	h := hashItem(it)
	s.mu.Lock()
	if !s.enabled || h == s.last {
		s.mu.Unlock()
		return
	}
	prev := s.last
	s.last = h
	s.mu.Unlock()

	if wait := time.Until(s.lastApply.Add(s.minApply)); wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			s.restoreLast(h, prev)
			return
		}
	}
	err := s.backend.Write(ctx, it)
	s.lastApply = time.Now()
	if err != nil {
		s.restoreLast(h, prev) // it never reached the clipboard
		s.log.Warn("cannot set the clipboard", "backend", s.backend.Name(), "err", err)
		return
	}
	s.notify(Event{Kind: EventReceived, Peer: peer, MIME: it.MIME, Size: len(it.Data)})
}

func (s *Service) restoreLast(h, prev [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == h {
		s.last = prev
	}
}

func (s *Service) register(peer crypto.NodeID) chan struct{} {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.links[peer] == nil {
		s.links[peer] = make(map[chan struct{}]struct{})
	}
	s.links[peer][ch] = struct{}{}
	return ch
}

func (s *Service) unregister(peer crypto.NodeID, ch chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.links[peer], ch)
	if len(s.links[peer]) == 0 {
		delete(s.links, peer)
	}
}
