package storage

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/protocol"
)

type memPeers struct {
	mu    sync.RWMutex
	peers map[crypto.NodeID]Peer
}

func newMemPeers() *memPeers { return &memPeers{peers: make(map[crypto.NodeID]Peer)} }

func (m *memPeers) Get(id crypto.NodeID) (Peer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.peers[id]
	if !ok {
		return Peer{}, ErrNotFound
	}
	return p.clone(), nil
}

func (m *memPeers) Put(p Peer) error {
	if err := p.validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.peers[p.NodeID] = p.clone()
	return nil
}

func (m *memPeers) Delete(id crypto.NodeID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.peers, id)
	return nil
}

func (m *memPeers) List() ([]Peer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Peer, 0, len(m.peers))
	for _, id := range slices.SortedFunc(maps.Keys(m.peers), compareNodeID) {
		out = append(out, m.peers[id].clone())
	}
	return out, nil
}

func (m *memPeers) Touch(id crypto.NodeID, lastSeen time.Time, endpoints []netip.AddrPort) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.peers[id]
	if !ok {
		return ErrNotFound
	}
	m.peers[id] = p.touched(lastSeen, endpoints)
	return nil
}

func compareNodeID(a, b crypto.NodeID) int { return slices.Compare(a[:], b[:]) }

// chatOrder mirrors the bolt key order: (SentAt, ID).
func chatOrder(a, b ChatMessage) int {
	if c := a.SentAt.Compare(b.SentAt); c != 0 {
		return c
	}
	return slices.Compare(a.ID[:], b.ID[:])
}

type memChat struct {
	mu   sync.RWMutex
	msgs map[crypto.NodeID][]ChatMessage // sorted by chatOrder
}

func newMemChat() *memChat { return &memChat{msgs: make(map[crypto.NodeID][]ChatMessage)} }

func (m *memChat) Append(msg ChatMessage) error {
	if err := msg.validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.msgs[msg.Peer]
	if slices.ContainsFunc(list, func(x ChatMessage) bool { return x.ID == msg.ID }) {
		return ErrExists
	}
	i, _ := slices.BinarySearchFunc(list, msg, chatOrder)
	m.msgs[msg.Peer] = slices.Insert(slices.Clone(list), i, msg)
	return nil
}

func (m *memChat) UpdateStatus(peer crypto.NodeID, id protocol.ID, status ChatStatus) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := m.msgs[peer]
	i := slices.IndexFunc(list, func(x ChatMessage) bool { return x.ID == id })
	if i < 0 {
		return false, ErrNotFound
	}
	next, changed, err := advance(list[i], status)
	if err != nil || !changed {
		return false, err
	}
	updated := slices.Clone(list)
	updated[i] = next
	m.msgs[peer] = updated
	return true, nil
}

func (m *memChat) Undelivered(peer crypto.NodeID) ([]ChatMessage, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []ChatMessage
	for _, msg := range m.msgs[peer] {
		if awaitingDelivery(msg) {
			out = append(out, msg)
		}
	}
	return out, nil
}

func (m *memChat) History(peer crypto.NodeID, before time.Time, limit int) ([]ChatMessage, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	list := m.msgs[peer]
	end := len(list)
	if !before.IsZero() {
		end, _ = slices.BinarySearchFunc(list, before, func(x ChatMessage, t time.Time) int {
			return cmp.Compare(x.SentAt.UnixNano(), t.UnixNano())
		})
	}
	start := max(0, end-historyLimit(limit))
	return slices.Clone(list[start:end]), nil
}

type memTransfers struct {
	mu sync.RWMutex
	m  map[protocol.ID]Transfer
}

func newMemTransfers() *memTransfers { return &memTransfers{m: make(map[protocol.ID]Transfer)} }

func (m *memTransfers) Put(tr Transfer) error {
	if err := tr.validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.m[tr.ID] = tr
	return nil
}

func (m *memTransfers) Get(id protocol.ID) (Transfer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	tr, ok := m.m[id]
	if !ok {
		return Transfer{}, ErrNotFound
	}
	return tr, nil
}

func (m *memTransfers) Delete(id protocol.ID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.m, id)
	return nil
}

func (m *memTransfers) List() ([]Transfer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Collect(maps.Values(m.m)), nil
}
