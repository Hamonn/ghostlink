// Package storage persists trusted peers, chat history and resumable transfer
// state. It offers a bbolt-backed Store and a purely in-memory Store, and can
// keep chat history in memory only while everything else is persisted.
package storage

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/protocol"
)

const (
	// MaxEndpoints bounds the remembered endpoints per peer.
	MaxEndpoints = 16
	// MaxHistory bounds a single History query.
	MaxHistory = 1000
)

var (
	ErrNotFound = errors.New("storage: not found")
	ErrExists   = errors.New("storage: already exists")
	ErrInvalid  = errors.New("storage: invalid record")
	ErrLocked   = errors.New("storage: database is locked by another process")
)

// Direction tells whether a message or transfer was sent or received.
type Direction uint8

const (
	Outgoing Direction = iota + 1
	Incoming
)

// ChatStatus is the delivery state of a chat message.
type ChatStatus uint8

const (
	StatusPending ChatStatus = iota + 1
	StatusSent
	StatusDelivered
	StatusFailed
)

// Peer is a peer whose SAS was verified by the user.
type Peer struct {
	NodeID     crypto.NodeID        `cbor:"1,keyasint"`
	PublicKey  [crypto.KeySize]byte `cbor:"2,keyasint"`
	Alias      string               `cbor:"3,keyasint,omitempty"`
	VerifiedAt time.Time            `cbor:"4,keyasint"`
	LastSeen   time.Time            `cbor:"5,keyasint,omitempty"`
	Endpoints  []netip.AddrPort     `cbor:"6,keyasint,omitempty"`
}

func (p Peer) validate() error {
	if p.PublicKey == ([crypto.KeySize]byte{}) {
		return fmt.Errorf("%w: peer has no public key", ErrInvalid)
	}
	if p.NodeID != crypto.NodeIDFromPublicKey(p.PublicKey) {
		return fmt.Errorf("%w: peer NodeID does not match its public key", ErrInvalid)
	}
	if len(p.Endpoints) > MaxEndpoints {
		return fmt.Errorf("%w: %d endpoints > %d", ErrInvalid, len(p.Endpoints), MaxEndpoints)
	}
	return nil
}

func (p Peer) clone() Peer {
	p.Endpoints = slices.Clone(p.Endpoints)
	return p
}

// touched returns a copy of p with lastSeen applied and fresh endpoints
// merged in front of the known ones (deduplicated, capped).
func (p Peer) touched(lastSeen time.Time, fresh []netip.AddrPort) Peer {
	merged := make([]netip.AddrPort, 0, MaxEndpoints)
	for _, ap := range slices.Concat(fresh, p.Endpoints) {
		if len(merged) == MaxEndpoints {
			break
		}
		if ap.IsValid() && !slices.Contains(merged, ap) {
			merged = append(merged, ap)
		}
	}
	out := p.clone()
	out.LastSeen = lastSeen
	out.Endpoints = merged
	return out
}

// ChatMessage is one stored chat message.
type ChatMessage struct {
	ID        protocol.ID   `cbor:"1,keyasint"`
	Peer      crypto.NodeID `cbor:"2,keyasint"`
	Direction Direction     `cbor:"3,keyasint"`
	Text      string        `cbor:"4,keyasint"`
	SentAt    time.Time     `cbor:"5,keyasint"`
	Status    ChatStatus    `cbor:"6,keyasint"`
}

func (m ChatMessage) validate() error {
	switch {
	case m.ID == (protocol.ID{}):
		return fmt.Errorf("%w: message has no ID", ErrInvalid)
	case m.Peer == (crypto.NodeID{}):
		return fmt.Errorf("%w: message has no peer", ErrInvalid)
	case m.SentAt.UnixNano() <= 0:
		return fmt.Errorf("%w: message timestamp %v out of range", ErrInvalid, m.SentAt)
	case m.Direction != Outgoing && m.Direction != Incoming:
		return fmt.Errorf("%w: direction %d", ErrInvalid, m.Direction)
	case m.Status < StatusPending || m.Status > StatusFailed:
		return fmt.Errorf("%w: status %d", ErrInvalid, m.Status)
	}
	return nil
}

// Transfer is the resumable state of an unfinished file transfer.
type Transfer struct {
	ID        protocol.ID   `cbor:"1,keyasint"`
	Peer      crypto.NodeID `cbor:"2,keyasint"`
	Direction Direction     `cbor:"3,keyasint"`
	Name      string        `cbor:"4,keyasint"`
	Size      uint64        `cbor:"5,keyasint"`
	Offset    uint64        `cbor:"6,keyasint"`
	Hash      protocol.Hash `cbor:"7,keyasint"`
	TempPath  string        `cbor:"8,keyasint"`
	UpdatedAt time.Time     `cbor:"9,keyasint"`
	IsDir     bool          `cbor:"10,keyasint,omitempty"`
	State     TransferState `cbor:"11,keyasint,omitempty"`
	Reason    string        `cbor:"12,keyasint,omitempty"` // why it failed or was cancelled
}

// TransferState is where a stored transfer stands. Zero (TransferActive)
// keeps records written before the field existed valid.
type TransferState uint8

const (
	// TransferActive: outgoing and still to be (re)offered, or incoming
	// accepted with a partial file at TempPath.
	TransferActive TransferState = iota
	// TransferCancelled: a tombstone. Outgoing: the receiver must still be
	// told. Incoming: re-offers of this ID are declined.
	TransferCancelled
	// TransferFailed: ended unsuccessfully (Reason says why); not retried.
	TransferFailed
	// TransferCompleted: incoming, received and saved. A receipt so a
	// re-offer after a lost reply is acknowledged instead of saved twice.
	TransferCompleted
)

func (tr Transfer) validate() error {
	switch {
	case tr.ID == (protocol.ID{}):
		return fmt.Errorf("%w: transfer has no ID", ErrInvalid)
	case tr.Peer == (crypto.NodeID{}):
		return fmt.Errorf("%w: transfer has no peer", ErrInvalid)
	case tr.Offset > tr.Size:
		return fmt.Errorf("%w: offset %d beyond size %d", ErrInvalid, tr.Offset, tr.Size)
	case tr.State > TransferCompleted:
		return fmt.Errorf("%w: transfer state %d", ErrInvalid, tr.State)
	}
	return nil
}

// PeerStore holds trusted peers.
type PeerStore interface {
	Get(id crypto.NodeID) (Peer, error)
	Put(p Peer) error
	Delete(id crypto.NodeID) error
	List() ([]Peer, error)
	// Touch records a successful contact: LastSeen and freshly seen endpoints.
	Touch(id crypto.NodeID, lastSeen time.Time, endpoints []netip.AddrPort) error
}

// ChatStore holds chat history.
type ChatStore interface {
	Append(m ChatMessage) error
	// UpdateStatus moves an outgoing message forward (Pending → Sent →
	// Delivered/Failed) and reports whether anything changed: repeating or
	// regressing a status is a no-op. Unknown and incoming messages yield
	// ErrNotFound.
	UpdateStatus(peer crypto.NodeID, id protocol.ID, status ChatStatus) (bool, error)
	// History returns up to limit messages (MaxHistory when limit <= 0)
	// strictly before `before` (no bound when zero), oldest first.
	History(peer crypto.NodeID, before time.Time, limit int) ([]ChatMessage, error)
	// Undelivered returns the peer's outgoing Pending and Sent messages,
	// oldest first, however deep they lie in the history.
	Undelivered(peer crypto.NodeID) ([]ChatMessage, error)
}

// statusRank orders delivery states; Delivered and Failed are terminal.
func statusRank(s ChatStatus) int {
	switch s {
	case StatusPending:
		return 0
	case StatusSent:
		return 1
	}
	return 2
}

// awaitingDelivery reports whether m belongs in the outbox.
func awaitingDelivery(m ChatMessage) bool {
	return m.Direction == Outgoing && (m.Status == StatusPending || m.Status == StatusSent)
}

// advance applies status to m if it moves an outgoing message forward.
func advance(m ChatMessage, status ChatStatus) (ChatMessage, bool, error) {
	if m.Direction != Outgoing {
		return m, false, ErrNotFound
	}
	if status < StatusPending || status > StatusFailed {
		return m, false, fmt.Errorf("%w: status %d", ErrInvalid, status)
	}
	if statusRank(status) <= statusRank(m.Status) {
		return m, false, nil
	}
	m.Status = status
	return m, true, nil
}

// TransferStore holds unfinished transfers.
type TransferStore interface {
	Put(tr Transfer) error
	Get(id protocol.ID) (Transfer, error)
	Delete(id protocol.ID) error
	List() ([]Transfer, error)
}

// Store groups the three repositories behind one lifecycle.
type Store struct {
	Peers     PeerStore
	Chat      ChatStore
	Transfers TransferStore

	closeOnce sync.Once
	closeFn   func() error
	closeErr  error
}

// Close releases the underlying database. It is idempotent.
func (s *Store) Close() error {
	s.closeOnce.Do(func() {
		if s.closeFn != nil {
			s.closeErr = s.closeFn()
		}
	})
	return s.closeErr
}

// OpenMemory returns a Store that keeps everything in memory.
func OpenMemory() *Store {
	return &Store{Peers: newMemPeers(), Chat: newMemChat(), Transfers: newMemTransfers()}
}

func historyLimit(limit int) int {
	if limit <= 0 || limit > MaxHistory {
		return MaxHistory
	}
	return limit
}
