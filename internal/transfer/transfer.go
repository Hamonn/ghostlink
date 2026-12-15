// Package transfer sends files and directories between authenticated peers
// with resume.
//
// The sender opens one file stream per transfer:
//
//	S→R FileOffer{ID, Name, Size, IsDir, Hash}
//	R→S FileAccept{Offset}            or FileCancel{Reason}
//	S→R FileChunk{ID, Offset, Data}…  strictly sequential
//	S→R FileComplete{ID, Hash}
//	R→S FileComplete{ID, Hash}        verified and saved, or FileCancel{Reason}
//
// Outgoing transfers are stored and offered again on every session until
// they finish; the receiver answers with the offset it has safely on disk.
// Incoming data goes to a partial file under the downloads directory's
// os.Root, is verified against the BLAKE2b-256 hash, and only then moved to
// a fresh name (never overwriting). Directories travel as tar.zst archives.
package transfer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/protocol"
	"github.com/hamonn/ghostlink/internal/storage"
)

const (
	defaultChunkSize    = 512 << 10
	defaultPersistEvery = 8 << 20
	// maxPendingPerPeer bounds offers awaiting a decision, so a peer cannot
	// pile up open streams and memory.
	maxPendingPerPeer    = 16
	defaultRetryInterval = 15 * time.Second
	stagingPerm          = 0o700
	// maxActivePerPeer bounds concurrent incoming transfers from one peer;
	// extra streams are closed and the sender retries later.
	maxActivePerPeer = 8
	// Incoming outcome records (receipts, declines, failures) are kept this
	// long and at most this many per peer.
	tombstoneTTL         = 30 * 24 * time.Hour
	maxTombstonesPerPeer = 200
	// freeSpaceReserve is left free on the downloads filesystem.
	freeSpaceReserve         = 64 << 20
	defaultFirstFrameTimeout = 30 * time.Second
)

var (
	ErrNotFound = errors.New("transfer: no such transfer")
	ErrBadPath  = errors.New("transfer: path must be an absolute path to a file or directory")
	ErrProtocol = errors.New("transfer: protocol violation")
)

// Store persists transfers (storage.TransferStore).
type Store interface {
	Put(tr storage.Transfer) error
	Get(id protocol.ID) (storage.Transfer, error)
	Delete(id protocol.ID) error
	List() ([]storage.Transfer, error)
}

// Conn is a bidirectional frame stream (a transport.Stream).
type Conn interface {
	ReadFrame() (protocol.Frame, error)
	WriteFrame(fr protocol.Frame) error
	Close() error
}

// Opener opens an outgoing file stream to a peer.
type Opener func(ctx context.Context) (Conn, error)

// State is a transfer's state as shown to users.
type State string

const (
	StatePending   State = "pending"   // incoming offer awaiting accept/cancel
	StateQueued    State = "queued"    // outgoing, waiting for the peer
	StatePaused    State = "paused"    // incoming, partly received, sender away
	StateActive    State = "active"    // data is flowing
	StateCancelled State = "cancelled" // outgoing cancel not yet delivered
	StateFailed    State = "failed"
)

// Info describes a transfer.
type Info struct {
	ID        protocol.ID
	Peer      crypto.NodeID
	Direction storage.Direction
	Name      string
	Size      uint64
	Offset    uint64
	IsDir     bool
	Hash      protocol.Hash
	State     State
	Reason    string // failed or cancelled transfers
	Path      string // EventCompleted (incoming): where it was saved
}

// EventKind classifies an Event.
type EventKind uint8

const (
	EventOffered   EventKind = iota + 1 // incoming offer awaits a decision
	EventStarted                        // data starts flowing (Info.Offset: resume point)
	EventProgress                       // periodic, Info.Offset updated
	EventCompleted                      // done; incoming Info.Path is set
	EventFailed                         // Info.Reason says why
	EventCancelled                      // declined or cancelled by either side
)

// Event reports transfer activity.
type Event struct {
	Kind EventKind
	Info Info
}

// Config configures a Service.
type Config struct {
	Store      Store
	Downloads  *Downloads
	StagingDir string                   // where outgoing directories are packed
	AutoAccept func(crypto.NodeID) bool // nil: always ask
	Notify     func(Event)              // must not block
	Logger     *slog.Logger
	Now        func() time.Time

	ChunkSize     int           // default 512 KiB (must stay well under the 4 MiB frame cap)
	PersistEvery  uint64        // receiver syncs and saves progress this often; default 8 MiB
	RetryInterval time.Duration // how often a session re-offers stalled transfers; default 15s
	// FreeSpace reports the bytes available in a directory (default: the
	// real filesystem). Offers that do not fit are declined.
	FreeSpace func(dir string) (uint64, error)
	// FirstFrameTimeout drops inbound streams that say nothing; default 30s.
	FirstFrameTimeout time.Duration
}

// Service runs file transfers.
type Service struct {
	cfg Config
	log *slog.Logger

	mu      sync.Mutex
	pending map[protocol.ID]*offer
	active  map[protocol.ID]*running
	links   map[crypto.NodeID]map[chan struct{}]struct{}
}

type offer struct {
	info   Info
	decide chan bool
}

type running struct {
	cancel          context.CancelFunc
	peer            crypto.NodeID
	incoming        bool
	userCancelled   bool // this side's user cancelled it
	senderCancelled bool // incoming: the sender cancelled it while it ran
	committed       bool // incoming: verified and being saved; cancels no longer apply
}

// New returns a Service.
func New(cfg Config) *Service {
	if cfg.ChunkSize <= 0 {
		cfg.ChunkSize = defaultChunkSize
	}
	if cfg.PersistEvery == 0 {
		cfg.PersistEvery = defaultPersistEvery
	}
	if cfg.RetryInterval <= 0 {
		cfg.RetryInterval = defaultRetryInterval
	}
	if cfg.FreeSpace == nil {
		cfg.FreeSpace = diskFree
	}
	if cfg.FirstFrameTimeout <= 0 {
		cfg.FirstFrameTimeout = defaultFirstFrameTimeout
	}
	if cfg.Notify == nil {
		cfg.Notify = func(Event) {}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Service{
		cfg: cfg, log: cfg.Logger,
		pending: make(map[protocol.ID]*offer),
		active:  make(map[protocol.ID]*running),
		links:   make(map[crypto.NodeID]map[chan struct{}]struct{}),
	}
}

func infoOf(tr storage.Transfer, state State) Info {
	return Info{
		ID: tr.ID, Peer: tr.Peer, Direction: tr.Direction, Name: tr.Name, Size: tr.Size,
		Offset: tr.Offset, IsDir: tr.IsDir, Hash: tr.Hash, State: state, Reason: tr.Reason,
	}
}

func (s *Service) notify(kind EventKind, info Info) { s.cfg.Notify(Event{Kind: kind, Info: info}) }

// Send queues src (an absolute path to a file or directory) for peer.
// Directories are packed first; the content hash is computed now, so a
// source that changes before it is sent fails verification on arrival.
func (s *Service) Send(peer crypto.NodeID, src string) (Info, error) {
	if !filepath.IsAbs(src) {
		return Info{}, fmt.Errorf("%w: %q", ErrBadPath, src)
	}
	fi, err := os.Stat(src)
	if err != nil {
		return Info{}, fmt.Errorf("transfer: %w", err)
	}
	if !fi.IsDir() && !fi.Mode().IsRegular() {
		return Info{}, fmt.Errorf("%w: %q is not a regular file or directory", ErrBadPath, src)
	}
	name, err := SafeName(filepath.Base(src))
	if err != nil {
		return Info{}, err
	}
	var id protocol.ID
	if _, err := rand.Read(id[:]); err != nil {
		return Info{}, fmt.Errorf("transfer: id: %w", err)
	}
	payload := src
	if fi.IsDir() {
		if payload, err = s.pack(id, src); err != nil {
			return Info{}, err
		}
	}
	tr, err := s.queue(id, peer, name, payload, fi.IsDir())
	if err != nil {
		if fi.IsDir() {
			_ = os.Remove(payload)
		}
		return Info{}, err
	}
	s.wake(peer)
	return infoOf(tr, StateQueued), nil
}

func (s *Service) queue(id protocol.ID, peer crypto.NodeID, name, payload string, isDir bool) (storage.Transfer, error) {
	f, err := os.Open(payload) // #nosec G304 -- a path the local user chose to send
	if err != nil {
		return storage.Transfer{}, fmt.Errorf("transfer: %w", err)
	}
	hash, size, err := hashReader(f)
	_ = f.Close()
	if err != nil {
		return storage.Transfer{}, err
	}
	tr := storage.Transfer{
		ID: id, Peer: peer, Direction: storage.Outgoing, Name: name, Size: size, Hash: hash,
		TempPath: payload, IsDir: isDir, UpdatedAt: s.cfg.Now(),
	}
	if err := s.cfg.Store.Put(tr); err != nil {
		return storage.Transfer{}, fmt.Errorf("transfer: store: %w", err)
	}
	return tr, nil
}

func (s *Service) pack(id protocol.ID, dir string) (string, error) {
	if err := os.MkdirAll(s.cfg.StagingDir, stagingPerm); err != nil {
		return "", fmt.Errorf("transfer: staging dir: %w", err)
	}
	p := filepath.Join(s.cfg.StagingDir, hex.EncodeToString(id[:])+".tar.zst")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, partFilePerm) // #nosec G304 -- hex-named file in our own staging dir
	if err != nil {
		return "", fmt.Errorf("transfer: staging file: %w", err)
	}
	skipped, err := Pack(dir, f)
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(p)
		return "", err
	}
	if skipped > 0 {
		s.log.Info("skipped links and special files while packing", "transfer", hex.EncodeToString(id[:]), "skipped", skipped)
	}
	return p, nil
}

// removeStaging deletes a packed directory archive once it is not needed.
func (s *Service) removeStaging(tr storage.Transfer) {
	if !tr.IsDir || s.cfg.StagingDir == "" || filepath.Dir(tr.TempPath) != filepath.Clean(s.cfg.StagingDir) {
		return
	}
	if err := os.Remove(tr.TempPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.log.Warn("remove staging archive", "err", err)
	}
}

// Accept accepts a pending incoming offer.
func (s *Service) Accept(id protocol.ID) error { return s.resolveOffer(id, true) }

func (s *Service) resolveOffer(id protocol.ID, accept bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o := s.pending[id]
	if o == nil {
		return ErrNotFound
	}
	select {
	case o.decide <- accept:
	default: // already decided
	}
	return nil
}

// Cancel declines a pending offer, aborts a running transfer, cancels a
// queued one, or dismisses a failed one.
func (s *Service) Cancel(id protocol.ID) error {
	if s.resolveOffer(id, false) == nil {
		return nil
	}
	// A finished (failed) transfer is dismissed even if its run is still
	// winding down: the outcome was stored before it was announced.
	if tr, err := s.cfg.Store.Get(id); err == nil && tr.State != storage.TransferActive {
		s.cancelRunning(id)
		s.removeStaging(tr)
		return s.cfg.Store.Delete(id)
	}
	if s.cancelRunning(id) {
		return nil
	}
	tr, err := s.cfg.Store.Get(id)
	if errors.Is(err, storage.ErrNotFound) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	switch {
	case tr.State != storage.TransferActive:
		s.removeStaging(tr)
		return s.cfg.Store.Delete(id)
	case tr.Direction == storage.Outgoing:
		return s.markOutgoingCancelled(tr)
	}
	// A paused incoming transfer: claim it so a concurrent re-offer cannot
	// start writing the partial file while it is being removed.
	r, _ := s.claimFor(id, tr.Peer, false, func() {})
	if r == nil {
		s.cancelRunning(id) // it just resumed: cancel that run instead
		return nil
	}
	defer s.release(id)
	if err := s.cfg.Downloads.RemovePart(id); err != nil {
		return err
	}
	tr.Reason = "cancelled by the receiver"
	if err := s.endIncoming(tr, storage.TransferCancelled, tr.Reason); err != nil {
		return err
	}
	s.notify(EventCancelled, infoOf(tr, StateCancelled))
	return nil
}

// cancelRunning flags a running transfer as cancelled by the user and stops
// it. A transfer that is already being saved is left to finish.
func (s *Service) cancelRunning(id protocol.ID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.active[id]
	if r == nil {
		return false
	}
	if !r.committed {
		r.userCancelled = true
		r.cancel()
	}
	return true
}

// markOutgoingCancelled keeps the record so the next session can tell the
// receiver, which may hold a partial file.
func (s *Service) markOutgoingCancelled(tr storage.Transfer) error {
	tr.State, tr.Reason, tr.UpdatedAt = storage.TransferCancelled, "cancelled by the sender", s.cfg.Now()
	if err := s.cfg.Store.Put(tr); err != nil {
		return err
	}
	s.removeStaging(tr)
	s.notify(EventCancelled, infoOf(tr, StateCancelled))
	s.wake(tr.Peer)
	return nil
}

// endIncoming records how an incoming transfer ended (a receipt, decline or
// failure), so re-offers of the same ID are answered from the record instead
// of starting again, then prunes the peer's old records.
func (s *Service) endIncoming(tr storage.Transfer, state storage.TransferState, reason string) error {
	tr.State, tr.Reason, tr.UpdatedAt = state, reason, s.cfg.Now()
	if state != storage.TransferCompleted {
		tr.Offset = 0
	}
	if err := s.cfg.Store.Put(tr); err != nil {
		return err
	}
	s.prune(tr.Peer)
	return nil
}

// prune drops the peer's incoming outcome records that are older than
// tombstoneTTL or beyond the newest maxTombstonesPerPeer.
func (s *Service) prune(peer crypto.NodeID) {
	all, err := s.cfg.Store.List()
	if err != nil {
		s.log.Warn("list transfers", "err", err)
		return
	}
	var ended []storage.Transfer
	for _, tr := range all {
		if tr.Peer == peer && tr.Direction == storage.Incoming && tr.State != storage.TransferActive {
			ended = append(ended, tr)
		}
	}
	slices.SortFunc(ended, func(a, b storage.Transfer) int { return b.UpdatedAt.Compare(a.UpdatedAt) })
	cutoff := s.cfg.Now().Add(-tombstoneTTL)
	for i, tr := range ended {
		if i >= maxTombstonesPerPeer || tr.UpdatedAt.Before(cutoff) {
			if err := s.cfg.Store.Delete(tr.ID); err != nil {
				s.log.Warn("prune transfer record", "err", err)
			}
		}
	}
}

// List returns pending offers and stored transfers, oldest first. Incoming
// receipts and declines are internal records and not listed.
func (s *Service) List() ([]Info, error) {
	all, err := s.cfg.Store.List()
	if err != nil {
		return nil, err
	}
	slices.SortFunc(all, func(a, b storage.Transfer) int { return a.UpdatedAt.Compare(b.UpdatedAt) })
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Info, 0, len(all)+len(s.pending))
	for _, o := range s.pending {
		out = append(out, o.info)
	}
	for _, tr := range all {
		if tr.Direction == storage.Incoming && (tr.State == storage.TransferCancelled || tr.State == storage.TransferCompleted) {
			continue
		}
		out = append(out, infoOf(tr, s.stateOf(tr)))
	}
	return out, nil
}

func (s *Service) stateOf(tr storage.Transfer) State {
	switch {
	case tr.State == storage.TransferFailed:
		return StateFailed
	case tr.State == storage.TransferCancelled:
		return StateCancelled
	case s.active[tr.ID] != nil:
		return StateActive
	case tr.Direction == storage.Incoming:
		return StatePaused
	}
	return StateQueued
}

// claimFor marks id as running. It fails (with a reason) if id is already
// running or pending, or if an incoming claim would exceed the peer's
// concurrent-transfer cap.
func (s *Service) claimFor(id protocol.ID, peer crypto.NodeID, incoming bool, cancel context.CancelFunc) (*running, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active[id] != nil || s.pending[id] != nil {
		return nil, "already in progress"
	}
	if incoming {
		n := 0
		for _, r := range s.active {
			if r.incoming && r.peer == peer {
				n++
			}
		}
		if n >= maxActivePerPeer {
			return nil, "too many concurrent transfers"
		}
	}
	r := &running{cancel: cancel, peer: peer, incoming: incoming}
	s.active[id] = r
	return r, ""
}

// commit marks a verified incoming transfer as being saved: from here on
// cancellations no longer apply. It reports false if one already did.
func (s *Service) commit(r *running) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.userCancelled || r.senderCancelled {
		return false
	}
	r.committed = true
	return true
}

func (s *Service) release(id protocol.ID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.active, id)
}

func (s *Service) userCancelled(r *running) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return r.userCancelled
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
		default:
		}
	}
}

func send(c Conn, t protocol.MsgType, v any) error {
	payload, err := protocol.Marshal(v)
	if err != nil {
		return err
	}
	return c.WriteFrame(protocol.Frame{Type: t, Payload: payload})
}

func decline(c Conn, id protocol.ID, reason string) error {
	if len(reason) > protocol.MaxCancelReason {
		reason = reason[:protocol.MaxCancelReason]
	}
	return send(c, protocol.MsgFileCancel, &protocol.FileCancel{TransferID: id, Reason: reason})
}

// decode strictly decodes a frame of the expected type.
func decode(fr protocol.Frame, want protocol.MsgType, v any) error {
	if fr.Type != want {
		return fmt.Errorf("%w: got %v, want %v", ErrProtocol, fr.Type, want)
	}
	if err := protocol.Unmarshal(fr.Payload, v); err != nil {
		return fmt.Errorf("%w: %w", ErrProtocol, err)
	}
	return nil
}

// printableReason keeps a peer-supplied reason safe to show and log.
func printableReason(r string) string {
	return strings.Map(func(c rune) rune {
		if unsafeRune(c) {
			return -1
		}
		return c
	}, r)
}
