package storage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/protocol"
	"go.etcd.io/bbolt"
	berrors "go.etcd.io/bbolt/errors"
)

const (
	dbFilePerm         = 0o600
	dbDirPerm          = 0o700
	defaultLockTimeout = time.Second
)

var (
	bucketPeers     = []byte("trusted_peers")
	bucketChat      = []byte("chat_history")
	bucketChatIndex = []byte("chat_index") // peer||msgID -> chat key
	// bucketChatOutbox holds the chat keys of outgoing Pending/Sent messages,
	// so undelivered messages are found without scanning history.
	bucketChatOutbox = []byte("chat_outbox")
	bucketTransfers  = []byte("transfer_state")
)

type options struct {
	ephemeralChat bool
	lockTimeout   time.Duration
}

// Option configures Open.
type Option func(*options)

// WithEphemeralChat keeps chat history in memory only; peers and transfer
// state are still persisted. Chat buckets written by an earlier non-ephemeral
// run are left untouched (neither read nor deleted).
func WithEphemeralChat() Option { return func(o *options) { o.ephemeralChat = true } }

func withLockTimeout(d time.Duration) Option { return func(o *options) { o.lockTimeout = d } }

// Open opens (creating if needed) the bbolt database at path with 0600
// permissions. It fails with ErrLocked if another process holds the file.
func Open(path string, opts ...Option) (*Store, error) {
	o := options{lockTimeout: defaultLockTimeout}
	for _, opt := range opts {
		opt(&o)
	}
	path = filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(path), dbDirPerm); err != nil {
		return nil, fmt.Errorf("storage: create directory: %w", err)
	}
	db, err := bbolt.Open(path, dbFilePerm, &bbolt.Options{Timeout: o.lockTimeout})
	if errors.Is(err, berrors.ErrTimeout) {
		return nil, fmt.Errorf("%w: %s", ErrLocked, path)
	}
	if err != nil {
		return nil, fmt.Errorf("storage: open %s: %w", path, err)
	}
	if err := restrictPerms(path); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := createBuckets(db, o.ephemeralChat); err != nil {
		_ = db.Close()
		return nil, err
	}

	s := &Store{
		Peers:     &boltPeers{db: db},
		Transfers: &boltTransfers{db: db},
		closeFn:   db.Close,
	}
	if o.ephemeralChat {
		s.Chat = newMemChat()
	} else {
		s.Chat = &boltChat{db: db}
	}
	return s, nil
}

// restrictPerms tightens a pre-existing database file (umask only narrows
// the mode of newly created files).
func restrictPerms(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if err := os.Chmod(path, dbFilePerm); err != nil {
		return fmt.Errorf("storage: chmod %s: %w", path, err)
	}
	return nil
}

func createBuckets(db *bbolt.DB, ephemeralChat bool) error {
	names := [][]byte{bucketPeers, bucketTransfers}
	if !ephemeralChat {
		names = append(names, bucketChat, bucketChatIndex, bucketChatOutbox)
	}
	return db.Update(func(tx *bbolt.Tx) error {
		for _, name := range names {
			if _, err := tx.CreateBucketIfNotExists(name); err != nil {
				return fmt.Errorf("storage: create bucket %s: %w", name, err)
			}
		}
		return nil
	})
}

type boltPeers struct{ db *bbolt.DB }

func (b *boltPeers) Get(id crypto.NodeID) (Peer, error) {
	var p Peer
	err := b.db.View(func(tx *bbolt.Tx) error {
		v := tx.Bucket(bucketPeers).Get(id[:])
		if v == nil {
			return ErrNotFound
		}
		return decode(v, &p)
	})
	return p, err
}

func (b *boltPeers) Put(p Peer) error {
	if err := p.validate(); err != nil {
		return err
	}
	v, err := encode(p)
	if err != nil {
		return err
	}
	return b.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketPeers).Put(p.NodeID[:], v)
	})
}

func (b *boltPeers) Delete(id crypto.NodeID) error {
	return b.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketPeers).Delete(id[:])
	})
}

func (b *boltPeers) List() ([]Peer, error) {
	var out []Peer
	err := b.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketPeers).ForEach(func(_, v []byte) error {
			var p Peer
			if err := decode(v, &p); err != nil {
				return err
			}
			out = append(out, p)
			return nil
		})
	})
	return out, err
}

func (b *boltPeers) Touch(id crypto.NodeID, lastSeen time.Time, endpoints []netip.AddrPort) error {
	return b.db.Update(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(bucketPeers)
		v := bucket.Get(id[:])
		if v == nil {
			return ErrNotFound
		}
		var p Peer
		if err := decode(v, &p); err != nil {
			return err
		}
		updated, err := encode(p.touched(lastSeen, endpoints))
		if err != nil {
			return err
		}
		return bucket.Put(id[:], updated)
	})
}

type boltChat struct{ db *bbolt.DB }

const chatKeyLen = len(crypto.NodeID{}) + 8 + len(protocol.ID{})

// chatKey orders messages per peer by time: peer || BE64(unixNano) || id.
func chatKey(peer crypto.NodeID, at time.Time, id protocol.ID) []byte {
	k := make([]byte, 0, chatKeyLen)
	k = append(k, peer[:]...)
	k = binary.BigEndian.AppendUint64(k, uint64(at.UnixNano())) // #nosec G115 -- validate() guarantees > 0
	return append(k, id[:]...)
}

func chatIndexKey(peer crypto.NodeID, id protocol.ID) []byte {
	return slices.Concat(peer[:], id[:])
}

func (b *boltChat) Append(m ChatMessage) error {
	if err := m.validate(); err != nil {
		return err
	}
	v, err := encode(m)
	if err != nil {
		return err
	}
	return b.db.Update(func(tx *bbolt.Tx) error {
		index := tx.Bucket(bucketChatIndex)
		ik := chatIndexKey(m.Peer, m.ID)
		if index.Get(ik) != nil {
			return ErrExists
		}
		k := chatKey(m.Peer, m.SentAt, m.ID)
		if err := tx.Bucket(bucketChat).Put(k, v); err != nil {
			return err
		}
		if awaitingDelivery(m) {
			if err := tx.Bucket(bucketChatOutbox).Put(k, nil); err != nil {
				return err
			}
		}
		return index.Put(ik, k)
	})
}

func (b *boltChat) UpdateStatus(peer crypto.NodeID, id protocol.ID, status ChatStatus) (bool, error) {
	changed := false
	err := b.db.Update(func(tx *bbolt.Tx) error {
		k := tx.Bucket(bucketChatIndex).Get(chatIndexKey(peer, id))
		if k == nil {
			return ErrNotFound
		}
		chat := tx.Bucket(bucketChat)
		var m ChatMessage
		if err := decode(chat.Get(k), &m); err != nil {
			return err
		}
		next, ok, err := advance(m, status)
		if err != nil || !ok {
			return err
		}
		v, err := encode(next)
		if err != nil {
			return err
		}
		if err := chat.Put(k, v); err != nil {
			return err
		}
		if !awaitingDelivery(next) {
			if err := tx.Bucket(bucketChatOutbox).Delete(k); err != nil {
				return err
			}
		}
		changed = true
		return nil
	})
	return changed, err
}

func (b *boltChat) Undelivered(peer crypto.NodeID) ([]ChatMessage, error) {
	var out []ChatMessage
	err := b.db.View(func(tx *bbolt.Tx) error {
		chat := tx.Bucket(bucketChat)
		c := tx.Bucket(bucketChatOutbox).Cursor()
		for k, _ := c.Seek(peer[:]); k != nil && bytes.HasPrefix(k, peer[:]); k, _ = c.Next() {
			var m ChatMessage
			if err := decode(chat.Get(k), &m); err != nil {
				return err
			}
			out = append(out, m)
		}
		return nil
	})
	return out, err
}

func (b *boltChat) History(peer crypto.NodeID, before time.Time, limit int) ([]ChatMessage, error) {
	limit = historyLimit(limit)
	upper := uint64(math.MaxUint64)
	if !before.IsZero() && before.UnixNano() > 0 {
		upper = uint64(before.UnixNano())
	}
	seek := binary.BigEndian.AppendUint64(slices.Clone(peer[:]), upper)

	var newestFirst []ChatMessage
	err := b.db.View(func(tx *bbolt.Tx) error {
		c := tx.Bucket(bucketChat).Cursor()
		var k, v []byte
		if sk, _ := c.Seek(seek); sk == nil {
			k, v = c.Last()
		} else {
			k, v = c.Prev() // Seek lands on the first key >= seek; we want strictly before
		}
		for ; k != nil && bytes.HasPrefix(k, peer[:]) && len(newestFirst) < limit; k, v = c.Prev() {
			var m ChatMessage
			if err := decode(v, &m); err != nil {
				return err
			}
			newestFirst = append(newestFirst, m)
		}
		return nil
	})
	slices.Reverse(newestFirst)
	return newestFirst, err
}

type boltTransfers struct{ db *bbolt.DB }

func (b *boltTransfers) Put(tr Transfer) error {
	if err := tr.validate(); err != nil {
		return err
	}
	v, err := encode(tr)
	if err != nil {
		return err
	}
	return b.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketTransfers).Put(tr.ID[:], v)
	})
}

func (b *boltTransfers) Get(id protocol.ID) (Transfer, error) {
	var tr Transfer
	err := b.db.View(func(tx *bbolt.Tx) error {
		v := tx.Bucket(bucketTransfers).Get(id[:])
		if v == nil {
			return ErrNotFound
		}
		return decode(v, &tr)
	})
	return tr, err
}

func (b *boltTransfers) Delete(id protocol.ID) error {
	return b.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketTransfers).Delete(id[:])
	})
}

func (b *boltTransfers) List() ([]Transfer, error) {
	var out []Transfer
	err := b.db.View(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketTransfers).ForEach(func(_, v []byte) error {
			var tr Transfer
			if err := decode(v, &tr); err != nil {
				return err
			}
			out = append(out, tr)
			return nil
		})
	})
	return out, err
}
