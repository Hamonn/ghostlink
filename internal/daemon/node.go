package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/discovery"
	"github.com/hamonn/ghostlink/internal/ipc"
	"github.com/hamonn/ghostlink/internal/storage"
	"github.com/hamonn/ghostlink/internal/transport"
)

// node is the unlocked state: identity, storage, transport and discovery.
type node struct {
	self  crypto.NodeID
	id    *crypto.Identity
	store *storage.Store
	tr    *transport.Transport
	hub   *hub
	log   *slog.Logger

	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu      sync.Mutex
	pending map[crypto.NodeID]*transport.Session // awaiting our SAS confirmation
}

func startNode(id *crypto.Identity, opts Options, h *hub, log *slog.Logger) (*node, error) {
	var sopts []storage.Option
	if opts.Config.EphemeralChat {
		sopts = append(sopts, storage.WithEphemeralChat())
	}
	store, err := storage.Open(opts.Paths.Database, sopts...)
	if err != nil {
		return nil, err
	}
	tr, err := transport.New(transport.Config{
		Identity:   id,
		Peers:      store.Peers,
		ListenAddr: opts.Config.ListenAddr,
		Logger:     log,
	})
	if err != nil {
		_ = store.Close()
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	n := &node{
		self: id.NodeID(), id: id, store: store, tr: tr, hub: h, log: log,
		cancel: cancel, pending: make(map[crypto.NodeID]*transport.Session),
	}
	n.wg.Go(n.pump)
	if opts.Config.MDNSEnabled() {
		n.startDiscovery(ctx)
	}
	return n, nil
}

func (n *node) startDiscovery(ctx context.Context) {
	svc, err := discovery.New(discovery.Config{
		Self:      n.self,
		Port:      int(n.tr.Addr().Port()),
		Announcer: discovery.Zeroconf{},
		Browser:   discovery.Zeroconf{},
		Peers:     n.store.Peers,
		Sink:      n.tr,
		Logger:    n.log,
	})
	if err != nil {
		n.log.Warn("mDNS discovery disabled", "err", err)
		return
	}
	n.wg.Go(func() {
		if err := svc.Run(ctx); err != nil {
			n.log.Warn("mDNS discovery stopped", "err", err)
		}
	})
}

// close stops discovery and the transport (which closes its event channel and
// ends pump), then releases storage and wipes the identity.
func (n *node) close() {
	n.cancel()
	if err := n.tr.Close(); err != nil {
		n.log.Warn("transport close", "err", err)
	}
	n.wg.Wait()
	if err := n.store.Close(); err != nil {
		n.log.Warn("storage close", "err", err)
	}
	n.id.Wipe()
}

// pump turns transport lifecycle events into ipc events and tracks sessions
// that wait for the user's SAS confirmation.
func (n *node) pump() {
	for ev := range n.tr.Events() {
		peer := ev.Peer.String()
		switch ev.Kind {
		case transport.EventPeerPending:
			n.setPending(ev.Session)
			sas := sasInfo(ev.SAS)
			n.hub.publish(ipc.Event{Kind: ipc.EventPeerPending, Peer: peer, Remote: ev.Session.RemoteAddr().String(), SAS: &sas})
		case transport.EventPeerAuthenticated:
			n.dropPending(ev.Peer, ev.Session)
			n.hub.publish(ipc.Event{Kind: ipc.EventPeerAuthenticated, Peer: peer, Alias: n.alias(ev.Peer)})
		case transport.EventPeerDisconnected:
			n.dropPending(ev.Peer, ev.Session)
			n.hub.publish(ipc.Event{Kind: ipc.EventPeerDisconnected, Peer: peer, Alias: n.alias(ev.Peer)})
		}
	}
}

func (n *node) setPending(s *transport.Session) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.pending[s.Peer()] = s
}

// dropPending forgets peer's pending session if it is s.
func (n *node) dropPending(peer crypto.NodeID, s *transport.Session) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if cur, ok := n.pending[peer]; ok && cur == s {
		delete(n.pending, peer)
	}
}

func (n *node) pendingSessions() map[crypto.NodeID]*transport.Session {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make(map[crypto.NodeID]*transport.Session, len(n.pending))
	for id, s := range n.pending {
		if s.State() == transport.StateClosed {
			delete(n.pending, id) // its Disconnected event may have raced pair()
			continue
		}
		out[id] = s
	}
	return out
}

func (n *node) alias(id crypto.NodeID) string {
	p, err := n.store.Peers.Get(id)
	if err != nil {
		return ""
	}
	return p.Alias
}

func (n *node) online(id crypto.NodeID) bool {
	s, ok := n.tr.Session(id)
	return ok && s.State() == transport.StateAuthenticated
}

func (n *node) status(st ipc.StatusResult) (ipc.StatusResult, error) {
	peers, err := n.store.Peers.List()
	if err != nil {
		return st, fmt.Errorf("list peers: %w", err)
	}
	st.Unlocked = true
	st.NodeID = n.self.String()
	st.ListenAddr = n.tr.Addr().String()
	st.Peers = len(peers)
	for _, p := range peers {
		if n.online(p.NodeID) {
			st.Online++
		}
	}
	st.Pending = len(n.pendingSessions())
	return st, nil
}

func sasInfo(s crypto.SAS) ipc.SASInfo {
	return ipc.SASInfo{Digits: s.Digits, Words: append([]string(nil), s.Words[:]...)}
}
