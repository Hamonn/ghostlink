package daemon

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/hamonn/ghostlink/internal/chat"
	"github.com/hamonn/ghostlink/internal/clipboard"
	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/discovery"
	"github.com/hamonn/ghostlink/internal/ipc"
	"github.com/hamonn/ghostlink/internal/storage"
	"github.com/hamonn/ghostlink/internal/transfer"
	"github.com/hamonn/ghostlink/internal/transport"
)

// stagingDirName holds packed outgoing directories, next to the database.
const stagingDirName = "staging"

// node is the unlocked state: identity, storage, transport and discovery.
type node struct {
	self  crypto.NodeID
	id    *crypto.Identity
	store *storage.Store
	tr    *transport.Transport
	hub   *hub
	log   *slog.Logger
	chat  *chat.Service
	files *transfer.Service
	clip  *clipboard.Service // nil when no clipboard is available
	dl    *transfer.Downloads

	ctx    context.Context // ends when the node closes
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu         sync.Mutex
	pending    map[crypto.NodeID]*transport.Session // awaiting our SAS confirmation
	public     netip.AddrPort                       // from STUN; zero if unknown
	advertised []netip.AddrPort                     // last list told to peers

	localAddrs func() ([]Addr, error)
}

// stunRefresh is how often the public address is checked again (NAT
// mappings and home IPs change).
const stunRefresh = 5 * time.Minute

func startNode(id *crypto.Identity, opts Options, h *hub, log *slog.Logger) (*node, error) {
	var sopts []storage.Option
	if opts.Config.EphemeralChat {
		sopts = append(sopts, storage.WithEphemeralChat())
	}
	store, err := storage.Open(opts.Paths.Database, sopts...)
	if err != nil {
		return nil, err
	}
	dl, err := transfer.OpenDownloads(opts.Config.DownloadsDir)
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	n := &node{
		self: id.NodeID(), id: id, store: store, dl: dl, hub: h, log: log,
		ctx: ctx, cancel: cancel, pending: make(map[crypto.NodeID]*transport.Session),
	}
	n.chat = chat.New(chat.Config{Store: store.Chat, Notify: n.onChat, Logger: log})
	autoAccept := opts.Config.AutoAcceptFiles
	n.files = transfer.New(transfer.Config{
		Store:      store.Transfers,
		Downloads:  dl,
		StagingDir: filepath.Join(filepath.Dir(opts.Paths.Database), stagingDirName),
		AutoAccept: func(crypto.NodeID) bool { return autoAccept },
		Notify:     n.onTransfer,
		Logger:     log,
	})
	// Session handlers start from the transport's hook, not from the event
	// channel, which drops events when full. runSession needs only ctx, wg
	// and chat, all set above.
	tr, err := transport.New(transport.Config{
		Identity:        id,
		Peers:           store.Peers,
		ListenAddr:      opts.Config.ListenAddr,
		Logger:          log,
		OnAuthenticated: n.runSession,
	})
	if err != nil {
		cancel()
		_ = dl.Close()
		_ = store.Close()
		return nil, err
	}
	n.tr = tr
	n.localAddrs = opts.LocalAddrs
	n.advertise()
	servers := slices.Clone(opts.Config.STUNServers)
	n.wg.Go(func() { n.followNetwork(ctx, servers) })
	n.startClipboard(ctx, opts)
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
	if err := n.dl.Close(); err != nil {
		n.log.Warn("downloads close", "err", err)
	}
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
	if pub := n.publicAddr(); pub.IsValid() {
		st.PublicAddr = pub.String()
	}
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

// Chat link retry policy while the session itself is still up: back off
// from chatRetryMin to chatRetryMax; a link that stayed up for chatStable
// resets the delay.
const (
	chatRetryMin = 2 * time.Second
	chatRetryMax = time.Minute
	chatStable   = 30 * time.Second
)

// runSession serves an authenticated session until it ends: it dispatches
// the peer's inbound streams and keeps an outgoing chat link open.
func (n *node) runSession(s *transport.Session) {
	ctx, cancel := context.WithCancel(n.ctx)
	n.wg.Go(func() {
		defer cancel()
		select {
		case <-s.Done():
		case <-ctx.Done():
		}
	})
	n.wg.Go(func() { n.acceptStreams(ctx, s) })
	n.wg.Go(func() { n.chatLink(ctx, s) })
	if n.clip != nil {
		n.wg.Go(func() {
			n.clip.Run(ctx, s.Peer(), func(ctx context.Context) (clipboard.Conn, error) {
				st, err := s.OpenStream(ctx, transport.StreamClipboard)
				if err != nil {
					return nil, err
				}
				return st, nil
			})
		})
	}
	n.wg.Go(func() {
		n.files.Run(ctx, s.Peer(), func(ctx context.Context) (transfer.Conn, error) {
			st, err := s.OpenStream(ctx, transport.StreamFile)
			if err != nil {
				return nil, err
			}
			return st, nil
		})
	})
}

func (n *node) acceptStreams(ctx context.Context, s *transport.Session) {
	peer := s.Peer()
	for {
		st, err := s.AcceptStream(ctx)
		if err != nil {
			return
		}
		switch st.Kind {
		case transport.StreamChat:
			n.wg.Go(func() {
				if err := n.chat.Serve(ctx, peer, st); err != nil {
					n.log.Debug("chat stream ended", "peer", peer.String(), "err", err)
				}
			})
		case transport.StreamClipboard:
			if n.clip == nil {
				_ = st.Close()
				continue
			}
			n.wg.Go(func() {
				if err := n.clip.Serve(ctx, peer, st); err != nil {
					n.log.Debug("clipboard stream ended", "peer", peer.String(), "err", err)
				}
			})
		case transport.StreamFile:
			n.wg.Go(func() {
				if err := n.files.Serve(ctx, peer, st); err != nil {
					n.log.Debug("file stream ended", "peer", peer.String(), "err", err)
				}
			})
		default:
			n.log.Debug("refusing unsupported stream", "peer", peer.String(), "kind", st.Kind.String())
			_ = st.Close()
		}
	}
}

func (n *node) chatLink(ctx context.Context, s *transport.Session) {
	peer := s.Peer()
	open := func(ctx context.Context) (chat.Conn, error) {
		st, err := s.OpenStream(ctx, transport.StreamChat)
		if err != nil {
			return nil, err
		}
		return st, nil
	}
	retry := time.NewTimer(0)
	defer retry.Stop()
	delay := chatRetryMin
	for {
		select {
		case <-ctx.Done():
			return
		case <-retry.C:
		}
		started := time.Now()
		err := n.chat.Run(ctx, peer, open)
		if ctx.Err() != nil {
			return
		}
		if time.Since(started) >= chatStable {
			delay = chatRetryMin
		}
		n.log.Debug("chat link ended; retrying", "peer", peer.String(), "in", delay, "err", err)
		retry.Reset(delay)
		delay = min(delay*2, chatRetryMax)
	}
}

// onChat publishes chat activity to ipc subscribers. Text goes only to the
// local, owner-only socket; it is never logged.
func (n *node) onChat(ev chat.Event) {
	kind := ipc.EventChatStatus
	if ev.Kind == chat.EventReceived {
		kind = ipc.EventChatMessage
	}
	entry := chatEntry(ev.Message)
	n.hub.publish(ipc.Event{Kind: kind, Peer: entry.Peer, Alias: n.alias(ev.Message.Peer), Chat: &entry})
}

func chatEntry(m storage.ChatMessage) ipc.ChatEntry {
	dir := ipc.DirectionIn
	if m.Direction == storage.Outgoing {
		dir = ipc.DirectionOut
	}
	return ipc.ChatEntry{
		ID: hex.EncodeToString(m.ID[:]), Peer: m.Peer.String(), Direction: dir,
		Text: m.Text, SentAt: m.SentAt, Status: chatStatus(m.Status),
	}
}

func chatStatus(s storage.ChatStatus) string {
	switch s {
	case storage.StatusPending:
		return ipc.StatusPending
	case storage.StatusSent:
		return ipc.StatusSent
	case storage.StatusDelivered:
		return ipc.StatusDelivered
	}
	return ipc.StatusFailed
}

var transferEvents = map[transfer.EventKind]ipc.EventKind{
	transfer.EventOffered:   ipc.EventTransferOffer,
	transfer.EventStarted:   ipc.EventTransferProgress,
	transfer.EventProgress:  ipc.EventTransferProgress,
	transfer.EventCompleted: ipc.EventTransferDone,
	transfer.EventFailed:    ipc.EventTransferFailed,
	transfer.EventCancelled: ipc.EventTransferCancelled,
}

// onTransfer publishes transfer activity to ipc subscribers.
func (n *node) onTransfer(ev transfer.Event) {
	info := transferInfo(ev.Info)
	n.hub.publish(ipc.Event{
		Kind: transferEvents[ev.Kind], Peer: info.Peer, Alias: n.alias(ev.Info.Peer), Transfer: &info,
	})
}

func transferInfo(i transfer.Info) ipc.TransferInfo {
	dir := ipc.DirectionIn
	if i.Direction == storage.Outgoing {
		dir = ipc.DirectionOut
	}
	return ipc.TransferInfo{
		ID: hex.EncodeToString(i.ID[:]), Peer: i.Peer.String(), Direction: dir, Name: i.Name,
		Size: i.Size, Offset: i.Offset, IsDir: i.IsDir, State: string(i.State), Reason: i.Reason, Path: i.Path,
	}
}

// startClipboard sets up clipboard sync if this system has a clipboard.
func (n *node) startClipboard(ctx context.Context, opts Options) {
	backend, err := opts.Clipboard()
	if err != nil {
		n.log.Info("clipboard sync unavailable", "err", err)
		return
	}
	n.clip = clipboard.New(clipboard.Config{
		Backend: backend, Enabled: opts.Config.Clipboard, Notify: n.onClipboard, Logger: n.log,
	})
	n.wg.Go(func() { n.clip.Watch(ctx) })
}

// onClipboard reports clipboard activity (never the content).
func (n *node) onClipboard(ev clipboard.Event) {
	dir := ipc.DirectionIn
	if ev.Kind == clipboard.EventSent {
		dir = ipc.DirectionOut
	}
	n.hub.publish(ipc.Event{
		Kind: ipc.EventClipboard, Peer: ev.Peer.String(), Alias: n.alias(ev.Peer),
		Clipboard: &ipc.ClipboardInfo{Direction: dir, MIME: ev.MIME, Size: ev.Size},
	})
}

func (n *node) clipboardStatus(p ipc.ClipboardParams) (ipc.ClipboardStatus, error) {
	if n.clip == nil {
		if p.Enabled != nil && *p.Enabled {
			return ipc.ClipboardStatus{}, ipc.ErrNoClipboard
		}
		return ipc.ClipboardStatus{}, nil
	}
	if p.Enabled != nil {
		n.clip.SetEnabled(*p.Enabled)
	}
	return ipc.ClipboardStatus{Available: true, Enabled: n.clip.Enabled(), Backend: n.clip.Backend()}, nil
}

// stunForget is how many failed checks in a row make us drop a public
// address we can no longer confirm.
const stunForget = 2

// followNetwork re-checks, now and every stunRefresh, the public address
// (via STUN, if servers are configured) and the LAN addresses, and tells
// peers whenever where we can be reached has changed.
func (n *node) followNetwork(ctx context.Context, servers []string) {
	failures := 0
	for {
		if len(servers) > 0 {
			addr, err := n.tr.DiscoverPublic(ctx, servers)
			switch {
			case err == nil:
				failures = 0
				n.setPublic(addr)
			case ctx.Err() == nil:
				failures++
				n.log.Info("public address unknown (STUN)", "err", err)
				if failures >= stunForget {
					n.setPublic(netip.AddrPort{})
				}
			}
		}
		n.advertise()
		select {
		case <-ctx.Done():
			return
		case <-time.After(stunRefresh):
		}
	}
}

func (n *node) setPublic(addr netip.AddrPort) {
	n.mu.Lock()
	changed := addr != n.public
	n.public = addr
	n.mu.Unlock()
	if changed && addr.IsValid() {
		n.log.Info("public address", "addr", addr.String())
	}
}

func (n *node) publicAddr() netip.AddrPort {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.public
}

// advertise tells peers where this node can be reached: LAN addresses and,
// when known, the public one.
func (n *node) advertise() {
	addrs, err := inviteAddrs(n.tr.Addr(), n.localAddrs)
	if err != nil {
		n.log.Debug("list local addresses", "err", err)
	}
	if pub := n.publicAddr(); pub.IsValid() {
		addrs = append(addrs, pub)
	}
	n.mu.Lock()
	same := slices.Equal(addrs, n.advertised)
	n.advertised = addrs
	n.mu.Unlock()
	if !same {
		n.tr.SetAdvertised(addrs)
	}
}
