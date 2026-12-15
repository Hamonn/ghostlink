// Package chat delivers text messages between authenticated peers.
//
// Each side sends over its own outgoing chat stream and receives acks on it:
//
//	sender                         receiver
//	ChatText{ID, SentAt, Text} ->  store (dedupe by ID), then
//	                            <- ChatAck{ID}
//
// Outgoing messages are stored first (Pending), marked Sent when handed to a
// stream and Delivered when acked. Every link (re)sends all undelivered
// messages once, so messages written while the peer was offline, or lost with
// a dropped connection, go out on the next session; the receiver's dedup
// makes the resend harmless. Message text is never logged.
package chat

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/protocol"
	"github.com/hamonn/ghostlink/internal/storage"
)

const (
	// MaxTextBytes bounds one message (well under the 4 MiB frame limit).
	MaxTextBytes = 64 * 1024
	// maxClockSkew is how far in the future a peer's timestamp may be before
	// the receive time is used instead.
	maxClockSkew = 5 * time.Minute
	// MaxOutbox bounds undelivered messages per peer, so a long-offline peer
	// cannot make the outbox (and every flush) grow without limit.
	MaxOutbox = 1000
)

var (
	ErrInvalidText = errors.New("chat: message must be 1..64 KiB of non-blank UTF-8 text")
	ErrOutboxFull  = errors.New("chat: too many undelivered messages for this peer")
	ErrProtocol    = errors.New("chat: protocol violation")
)

// Store is the chat history repository (storage.ChatStore).
type Store interface {
	Append(m storage.ChatMessage) error
	UpdateStatus(peer crypto.NodeID, id protocol.ID, status storage.ChatStatus) (bool, error)
	Undelivered(peer crypto.NodeID) ([]storage.ChatMessage, error)
}

// Conn is a bidirectional frame stream (a transport.Stream).
type Conn interface {
	ReadFrame() (protocol.Frame, error)
	WriteFrame(fr protocol.Frame) error
	Close() error
}

// Opener opens an outgoing chat stream to a peer.
type Opener func(ctx context.Context) (Conn, error)

// EventKind classifies an Event.
type EventKind uint8

const (
	// EventReceived: a new incoming message was stored.
	EventReceived EventKind = iota + 1
	// EventStatus: an outgoing message changed status (Sent, Delivered).
	EventStatus
)

// Event reports chat activity. For EventStatus, Message carries ID, Peer,
// Direction and Status but no Text.
type Event struct {
	Kind    EventKind
	Message storage.ChatMessage
}

// Config configures a Service.
type Config struct {
	Store  Store
	Notify func(Event) // must not block; nil discards events
	Logger *slog.Logger
	Now    func() time.Time // test hook
}

// Service sends and receives chat messages.
type Service struct {
	store  Store
	notify func(Event)
	log    *slog.Logger
	now    func() time.Time

	mu        sync.Mutex
	links     map[crypto.NodeID]map[chan struct{}]struct{} // wake channels of active links
	lastStamp time.Time                                    // newest SentAt handed out
}

// New returns a Service.
func New(cfg Config) *Service {
	s := &Service{
		store: cfg.Store, notify: cfg.Notify, log: cfg.Logger, now: cfg.Now,
		links: make(map[crypto.NodeID]map[chan struct{}]struct{}),
	}
	if s.notify == nil {
		s.notify = func(Event) {}
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.now == nil {
		s.now = time.Now
	}
	return s
}

func validText(text string) bool {
	return text != "" && len(text) <= MaxTextBytes && utf8.ValidString(text) && strings.TrimSpace(text) != ""
}

// Send stores text for peer as a pending outgoing message and wakes any live
// link to that peer. Delivery happens whenever a link runs.
func (s *Service) Send(peer crypto.NodeID, text string) (storage.ChatMessage, error) {
	if !validText(text) {
		return storage.ChatMessage{}, ErrInvalidText
	}
	queued, err := s.store.Undelivered(peer)
	if err != nil {
		return storage.ChatMessage{}, fmt.Errorf("chat: read outbox: %w", err)
	}
	if len(queued) >= MaxOutbox {
		return storage.ChatMessage{}, ErrOutboxFull
	}
	var id protocol.ID
	if _, err := rand.Read(id[:]); err != nil {
		return storage.ChatMessage{}, fmt.Errorf("chat: message id: %w", err)
	}
	m := storage.ChatMessage{
		ID: id, Peer: peer, Direction: storage.Outgoing, Text: text,
		SentAt: s.stamp(), Status: storage.StatusPending,
	}
	if err := s.store.Append(m); err != nil {
		return storage.ChatMessage{}, fmt.Errorf("chat: store message: %w", err)
	}
	s.wake(peer)
	return m, nil
}

// stamp returns a send time later than any handed out before. Messages are
// ordered by that time, and a coarse clock (Windows) would otherwise give
// quick messages equal times and so a random order.
func (s *Service) stamp() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.now()
	if !t.After(s.lastStamp) {
		t = s.lastStamp.Add(time.Nanosecond)
	}
	s.lastStamp = t
	return t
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

func (s *Service) wake(peer crypto.NodeID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.links[peer] {
		select {
		case ch <- struct{}{}:
		default: // a wake-up is already pending
		}
	}
}

// Run opens a chat stream with open and delivers peer's undelivered messages
// over it until ctx ends or the stream fails. It returns ctx.Err() after
// cancellation, otherwise the error that ended the link.
func (s *Service) Run(ctx context.Context, peer crypto.NodeID, open Opener) error {
	conn, err := open(ctx)
	if err != nil {
		return err
	}
	parent := ctx
	ctx, cancel := context.WithCancel(ctx)
	// Closing on cancellation also unblocks a write stuck on flow control.
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()
	wake := s.register(peer) // before the first flush, so no Send is missed
	defer s.unregister(peer, wake)

	var wg sync.WaitGroup
	readErr := make(chan error, 1)
	wg.Go(func() {
		readErr <- s.readAcks(peer, conn)
		cancel()
	})
	finish := func(err error) error {
		cancel()
		_ = conn.Close()
		wg.Wait()
		if parent.Err() != nil {
			return parent.Err()
		}
		if err == nil {
			err = <-readErr
		}
		return err
	}

	sent := make(map[protocol.ID]bool) // already sent on this link
	for {
		if err := s.flush(peer, conn, sent); err != nil {
			return finish(err)
		}
		select {
		case <-ctx.Done():
			return finish(nil)
		case <-wake:
		}
	}
}

// flush writes every undelivered outgoing message not yet sent on this link,
// oldest first.
func (s *Service) flush(peer crypto.NodeID, conn Conn, sent map[protocol.ID]bool) error {
	msgs, err := s.store.Undelivered(peer)
	if err != nil {
		return fmt.Errorf("chat: read outbox: %w", err)
	}
	for _, m := range msgs {
		if sent[m.ID] {
			continue
		}
		// Mark Sent before writing: an ack may race back and set Delivered
		// as soon as the frame is out. The store never moves a status
		// backwards, so a concurrent link's Delivered is not undone.
		if m.Status == storage.StatusPending {
			changed, err := s.store.UpdateStatus(peer, m.ID, storage.StatusSent)
			if err != nil {
				return fmt.Errorf("chat: update status: %w", err)
			}
			if changed {
				s.notifyStatus(peer, m.ID, storage.StatusSent)
			}
		}
		payload, err := protocol.Marshal(&protocol.ChatText{ID: m.ID, SentAtUnixMs: m.SentAt.UnixMilli(), Text: m.Text})
		if err != nil {
			return err
		}
		if err := conn.WriteFrame(protocol.Frame{Type: protocol.MsgChatText, Payload: payload}); err != nil {
			return fmt.Errorf("chat: send: %w", err)
		}
		sent[m.ID] = true
	}
	return nil
}

func (s *Service) readAcks(peer crypto.NodeID, conn Conn) error {
	for {
		fr, err := conn.ReadFrame()
		if err != nil {
			return err
		}
		if fr.Type != protocol.MsgChatAck {
			return fmt.Errorf("%w: unexpected %v on chat link", ErrProtocol, fr.Type)
		}
		var ack protocol.ChatAck
		if err := protocol.Unmarshal(fr.Payload, &ack); err != nil {
			return fmt.Errorf("%w: %w", ErrProtocol, err)
		}
		changed, err := s.store.UpdateStatus(peer, ack.ID, storage.StatusDelivered)
		switch {
		case errors.Is(err, storage.ErrNotFound):
			s.log.Debug("ack for unknown chat message", "peer", peer.String())
		case err != nil:
			s.log.Warn("record chat delivery", "peer", peer.String(), "err", err)
		case changed: // repeated acks change nothing and stay silent
			s.notifyStatus(peer, ack.ID, storage.StatusDelivered)
		}
	}
}

func (s *Service) notifyStatus(peer crypto.NodeID, id protocol.ID, status storage.ChatStatus) {
	s.notify(Event{Kind: EventStatus, Message: storage.ChatMessage{
		ID: id, Peer: peer, Direction: storage.Outgoing, Status: status,
	}})
}

// Serve stores the messages peer sends on an inbound chat stream and acks
// each one, until the stream ends (nil), ctx ends, or the peer misbehaves
// (ErrProtocol). A storage failure is returned without acking, so the
// sender retries on a later link.
func (s *Service) Serve(ctx context.Context, peer crypto.NodeID, conn Conn) error {
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer conn.Close()
	for {
		fr, err := conn.ReadFrame()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
				return nil
			}
			return err
		}
		m, err := s.incoming(peer, fr)
		if err != nil {
			s.log.Warn("dropping chat stream", "peer", peer.String(), "err", err)
			return err
		}
		err = s.store.Append(m)
		duplicate := errors.Is(err, storage.ErrExists)
		if err != nil && !duplicate {
			return fmt.Errorf("chat: store incoming message: %w", err)
		}
		if !duplicate { // before the ack: a failed ack must not lose the event
			s.notify(Event{Kind: EventReceived, Message: m})
		}
		ack, err := protocol.Marshal(&protocol.ChatAck{ID: m.ID})
		if err != nil {
			return err
		}
		if err := conn.WriteFrame(protocol.Frame{Type: protocol.MsgChatAck, Payload: ack}); err != nil {
			return fmt.Errorf("chat: ack: %w", err)
		}
	}
}

func (s *Service) incoming(peer crypto.NodeID, fr protocol.Frame) (storage.ChatMessage, error) {
	if fr.Type != protocol.MsgChatText {
		return storage.ChatMessage{}, fmt.Errorf("%w: unexpected %v on chat stream", ErrProtocol, fr.Type)
	}
	var ct protocol.ChatText
	if err := protocol.Unmarshal(fr.Payload, &ct); err != nil {
		return storage.ChatMessage{}, fmt.Errorf("%w: %w", ErrProtocol, err)
	}
	if !validText(ct.Text) {
		return storage.ChatMessage{}, fmt.Errorf("%w: %w", ErrProtocol, ErrInvalidText)
	}
	return storage.ChatMessage{
		ID: ct.ID, Peer: peer, Direction: storage.Incoming, Text: ct.Text,
		SentAt: s.clamp(ct.SentAtUnixMs), Status: storage.StatusDelivered,
	}, nil
}

// clamp keeps a peer's claimed send time unless it is missing or implausibly
// far in the future, in which case the receive time is used.
func (s *Service) clamp(ms int64) time.Time {
	now := s.now()
	if ms <= 0 {
		return now
	}
	t := time.UnixMilli(ms)
	if t.After(now.Add(maxClockSkew)) {
		return now
	}
	return t
}
