package daemon

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hamonn/ghostlink/internal/chat"
	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/ipc"
	"github.com/hamonn/ghostlink/internal/nat"
	"github.com/hamonn/ghostlink/internal/storage"
	"github.com/hamonn/ghostlink/internal/transport"
	"github.com/hamonn/ghostlink/pkg/invite"
)

const maxAliasLen = 64

func (n *node) call(ctx context.Context, method string, params ipc.Params, localAddrs func() ([]Addr, error)) (any, error) {
	switch method {
	case ipc.MethodInvite:
		return n.invite(localAddrs)
	case ipc.MethodPeers:
		return n.peers()
	case ipc.MethodPair:
		var p ipc.PairParams
		if err := params.Decode(&p); err != nil {
			return nil, err
		}
		return n.pair(ctx, p)
	case ipc.MethodSend:
		var p ipc.SendParams
		if err := params.Decode(&p); err != nil {
			return nil, err
		}
		return n.send(p)
	case ipc.MethodHistory:
		var p ipc.HistoryParams
		if err := params.Decode(&p); err != nil {
			return nil, err
		}
		return n.history(p)
	case ipc.MethodSendFile:
		var p ipc.SendFileParams
		if err := params.Decode(&p); err != nil {
			return nil, err
		}
		return n.sendFile(p)
	case ipc.MethodTransfers:
		return n.transfers()
	case ipc.MethodClipboard:
		var p ipc.ClipboardParams
		if len(params) > 0 {
			if err := params.Decode(&p); err != nil {
				return nil, err
			}
		}
		return n.clipboardStatus(p)
	case ipc.MethodAcceptFile, ipc.MethodCancelTransfer:
		var p ipc.TransferRef
		if err := params.Decode(&p); err != nil {
			return nil, err
		}
		return nil, n.decideTransfer(method, p.ID)
	}
	var ref ipc.PeerRef
	if err := params.Decode(&ref); err != nil {
		return nil, err
	}
	switch method {
	case ipc.MethodConfirm:
		return nil, n.confirm(ref)
	case ipc.MethodReject:
		return nil, n.reject(ref)
	case ipc.MethodRevoke:
		return nil, n.revoke(ref)
	}
	return nil, fmt.Errorf("%w: %q", ipc.ErrUnknownMethod, method)
}

func (n *node) invite(localAddrs func() ([]Addr, error)) (ipc.InviteResult, error) {
	addrs, err := inviteAddrs(n.tr.Addr(), localAddrs)
	if err != nil {
		return ipc.InviteResult{}, err
	}
	public := n.publicAddr()
	if !nat.Routable(public) {
		public = netip.AddrPort{} // e.g. carrier-grade NAT: not reachable from outside
	}
	inv, err := invite.New(n.id.NoisePublic, addrs, public)
	if err != nil {
		return ipc.InviteResult{}, fmt.Errorf("build invite: %w", err)
	}
	s, err := inv.Encode()
	if err != nil {
		return ipc.InviteResult{}, fmt.Errorf("encode invite: %w", err)
	}
	return ipc.InviteResult{Invite: s, Addrs: len(addrs)}, nil
}

// pair dials the node behind an invite and returns the SAS to compare. The
// answering node must hold the invite's key: an address is never proof of
// identity.
func (n *node) pair(ctx context.Context, p ipc.PairParams) (ipc.PairResult, error) {
	inv, err := invite.Parse(p.Invite)
	if err != nil {
		return ipc.PairResult{}, fmt.Errorf("%w: %w", ipc.ErrBadRequest, err)
	}
	if inv.NodeID == n.self {
		return ipc.PairResult{}, fmt.Errorf("%w: that is this node's own invite", ipc.ErrBadRequest)
	}
	targets, err := pairTargets(inv, p.Addr)
	if err != nil {
		return ipc.PairResult{}, err
	}

	s, internet, dialErr := n.dialInvite(ctx, inv, targets)
	if s == nil {
		// Two devices behind NATs meet by both running pair at once: our own
		// dials may all fail while the other side's connection gets through.
		s = n.awaitPeerSession(ctx, inv, pairSettleInternet)
	}
	if s == nil {
		if err := ctx.Err(); err != nil {
			return ipc.PairResult{}, err
		}
		return ipc.PairResult{}, dialErr
	}
	s = n.settlePairing(ctx, inv, s, internet)
	if s.State() == transport.StateClosed {
		// Closed while we waited for the other side's connection, with
		// nothing to replace it: the other device said no (or went away).
		return ipc.PairResult{}, fmt.Errorf("%w: the other device rejected or dropped the pairing", ipc.ErrUnreachable)
	}

	trusted := n.trusted(inv.NodeID)
	if !trusted {
		n.setPending(s)
	}
	return ipc.PairResult{
		Peer:           inv.NodeID.String(),
		Remote:         s.RemoteAddr().String(),
		SAS:            sasInfo(s.SAS()),
		AlreadyTrusted: trusted,
	}, nil
}

// How long pair waits for the other side's connection when both sides pair
// at once: over the internet the two dials can finish seconds apart.
const (
	pairSettleLAN      = 500 * time.Millisecond
	pairSettleInternet = 5 * time.Second
	pairPoll           = 50 * time.Millisecond
)

// dialInvite dials every target at once, so unreachable addresses (another
// network's LAN) do not delay the one that works. It returns the peer's
// session, whether a winning address was on the internet, and otherwise
// the most telling error. A wrong node at an address (e.g. a reassigned
// DHCP lease) is never trusted.
func (n *node) dialInvite(ctx context.Context, inv invite.Invite, targets []netip.AddrPort) (*transport.Session, bool, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		ap  netip.AddrPort
		s   *transport.Session
		err error
	}
	results := make(chan result, len(targets))
	var wg sync.WaitGroup
	for _, ap := range targets {
		wg.Go(func() {
			s, err := n.tr.Dial(ctx, ap)
			results <- result{ap, s, err}
		})
	}
	go func() { wg.Wait(); close(results) }()

	var lastErr, mismatch error
	internet := false
	found := false
	for r := range results {
		switch {
		case r.err != nil:
			lastErr = r.err
		case r.s.Peer() != inv.NodeID || r.s.PeerKey() != inv.PublicKey:
			if r.s.State() != transport.StateAuthenticated { // never drop a trusted peer's live session
				_ = r.s.Close()
			}
			mismatch = fmt.Errorf("%w: %s answered at %s, invite is for %s", ipc.ErrUnexpectedPeer, r.s.Peer(), r.ap, inv.NodeID)
		default:
			found = true
			internet = internet || nat.Routable(r.ap)
			cancel() // the other addresses are no longer needed
		}
	}
	// Every dial has returned. Parallel successes replace each other, so the
	// session to use is whichever the transport kept.
	if found {
		if s, ok := n.tr.Session(inv.NodeID); ok && s.PeerKey() == inv.PublicKey {
			return s, internet, nil
		}
	}
	if mismatch != nil {
		return nil, false, mismatch
	}
	if lastErr == nil {
		lastErr = errors.New("no address to dial")
	}
	return nil, false, fmt.Errorf("%w: %w", ipc.ErrUnreachable, lastErr)
}

// awaitPeerSession waits up to d for a connection from the invite's node.
func (n *node) awaitPeerSession(ctx context.Context, inv invite.Invite, d time.Duration) *transport.Session {
	deadline := time.NewTimer(d)
	defer deadline.Stop()
	tick := time.NewTicker(pairPoll)
	defer tick.Stop()
	for {
		if s, ok := n.tr.Session(inv.NodeID); ok && s.PeerKey() == inv.PublicKey && s.State() != transport.StateClosed {
			return s
		}
		select {
		case <-ctx.Done():
			return nil
		case <-deadline.C:
			return nil
		case <-tick.C:
		}
	}
}

// settlePairing makes both sides show the words of the same connection. When
// both sides pair at once there are two connections, and the transport keeps
// the one opened by the lower node ID. As the higher node, our own connection
// may still be replaced, so wait a moment for the other side's before showing
// any words. The lower node's own connection always wins: no wait.
func (n *node) settlePairing(ctx context.Context, inv invite.Invite, s *transport.Session, internet bool) *transport.Session {
	if !s.Outgoing() || bytes.Compare(n.self[:], inv.NodeID[:]) < 0 || n.trusted(inv.NodeID) {
		return s
	}
	d := pairSettleLAN
	if internet {
		d = pairSettleInternet
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return s
		case <-timer.C:
			return s
		case <-s.Done():
			// Replaced (or closed): use whatever connection survived.
			next := n.awaitPeerSession(ctx, inv, pairSettleLAN)
			if next == nil {
				return s
			}
			s = next
			if !s.Outgoing() {
				return s // the lower node's connection: final
			}
		}
	}
}

func pairTargets(inv invite.Invite, override string) ([]netip.AddrPort, error) {
	if override != "" {
		ap, err := netip.ParseAddrPort(override)
		if err != nil || ap.Port() == 0 {
			return nil, fmt.Errorf("%w: address %q (want host:port)", ipc.ErrBadRequest, override)
		}
		return []netip.AddrPort{ap}, nil
	}
	targets := append([]netip.AddrPort(nil), inv.LocalAddrs...)
	if inv.PublicAddr.IsValid() {
		targets = append(targets, inv.PublicAddr)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w: invite carries no addresses; pass one with --addr", ipc.ErrBadRequest)
	}
	return targets, nil
}

func (n *node) trusted(id crypto.NodeID) bool {
	_, err := n.store.Peers.Get(id)
	return err == nil
}

func (n *node) confirm(ref ipc.PeerRef) error {
	if err := validateAlias(ref.Alias); err != nil {
		return err
	}
	if ref.SAS == nil {
		return fmt.Errorf("%w: confirm needs the SAS the user compared", ipc.ErrBadRequest)
	}
	id, s, err := n.resolvePending(ref.Peer)
	if err != nil {
		return err
	}
	if !sameSAS(s.SAS(), *ref.SAS) {
		return ipc.ErrSASChanged
	}
	if err := s.ConfirmSAS(ref.Alias); err != nil {
		if errors.Is(err, transport.ErrSessionClosed) {
			return fmt.Errorf("%w: the pairing connection closed; pair again", ipc.ErrNotFound)
		}
		return err
	}
	n.dropPending(id, s)
	n.log.Info("peer confirmed", "peer", id.String())
	return nil
}

func (n *node) reject(ref ipc.PeerRef) error {
	id, s, err := n.resolvePending(ref.Peer)
	if err != nil {
		return err
	}
	n.dropPending(id, s)
	return s.RejectSAS()
}

func (n *node) resolvePending(ref string) (crypto.NodeID, *transport.Session, error) {
	pending := n.pendingSessions()
	cands := make([]candidate, 0, len(pending))
	for id := range pending {
		cands = append(cands, candidate{id: id})
	}
	id, err := resolvePeer(ref, cands)
	if err != nil {
		return crypto.NodeID{}, nil, fmt.Errorf("%w (no pending pairing matches %q)", err, ref)
	}
	return id, pending[id], nil
}

func (n *node) revoke(ref ipc.PeerRef) error {
	id, err := n.resolveTrusted(ref.Peer)
	if err != nil {
		return err
	}
	return n.tr.RevokePeer(id)
}

func (n *node) resolveTrusted(ref string) (crypto.NodeID, error) {
	peers, err := n.store.Peers.List()
	if err != nil {
		return crypto.NodeID{}, fmt.Errorf("list peers: %w", err)
	}
	cands := make([]candidate, 0, len(peers))
	for _, p := range peers {
		cands = append(cands, candidate{id: p.NodeID, alias: p.Alias})
	}
	return resolvePeer(ref, cands)
}

// defaultHistory is the page size when a client does not ask for one.
const defaultHistory = 50

func (n *node) send(p ipc.SendParams) (ipc.ChatEntry, error) {
	id, err := n.resolveTrusted(p.Peer)
	if err != nil {
		return ipc.ChatEntry{}, err
	}
	m, err := n.chat.Send(id, p.Text)
	if errors.Is(err, chat.ErrInvalidText) || errors.Is(err, chat.ErrOutboxFull) {
		return ipc.ChatEntry{}, fmt.Errorf("%w: %w", ipc.ErrBadRequest, err)
	}
	if err != nil {
		return ipc.ChatEntry{}, err
	}
	return chatEntry(m), nil
}

func (n *node) history(p ipc.HistoryParams) (ipc.HistoryResult, error) {
	id, err := n.resolveTrusted(p.Peer)
	if err != nil {
		return ipc.HistoryResult{}, err
	}
	limit := p.Limit
	if limit <= 0 {
		limit = defaultHistory
	}
	msgs, err := n.store.Chat.History(id, p.Before, min(limit, storage.MaxHistory))
	if err != nil {
		return ipc.HistoryResult{}, fmt.Errorf("read history: %w", err)
	}
	res := ipc.HistoryResult{Messages: make([]ipc.ChatEntry, 0, len(msgs))}
	for _, m := range msgs {
		res.Messages = append(res.Messages, chatEntry(m))
	}
	return res, nil
}

func (n *node) peers() (ipc.PeersResult, error) {
	peers, err := n.store.Peers.List()
	if err != nil {
		return ipc.PeersResult{}, fmt.Errorf("list peers: %w", err)
	}
	var res ipc.PeersResult
	for _, p := range peers {
		info := ipc.PeerInfo{
			NodeID: p.NodeID.String(), Alias: p.Alias, Online: n.online(p.NodeID),
			VerifiedAt: p.VerifiedAt, LastSeen: p.LastSeen,
		}
		for _, ep := range p.Endpoints {
			info.Endpoints = append(info.Endpoints, ep.String())
		}
		res.Trusted = append(res.Trusted, info)
	}
	for id, s := range n.pendingSessions() {
		res.Pending = append(res.Pending, ipc.PendingInfo{
			NodeID: id.String(), Remote: s.RemoteAddr().String(), SAS: sasInfo(s.SAS()),
		})
	}
	return res, nil
}

// sameSAS compares the session's SAS with the one the user was shown.
func sameSAS(have crypto.SAS, shown ipc.SASInfo) bool {
	if subtle.ConstantTimeCompare([]byte(have.Digits), []byte(shown.Digits)) != 1 || len(shown.Words) != len(have.Words) {
		return false
	}
	for i, w := range have.Words {
		if shown.Words[i] != w {
			return false
		}
	}
	return true
}

func validateAlias(alias string) error {
	if !utf8.ValidString(alias) || utf8.RuneCountInString(alias) > maxAliasLen {
		return fmt.Errorf("%w: alias must be valid UTF-8 of at most %d characters", ipc.ErrBadRequest, maxAliasLen)
	}
	for _, r := range alias {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: alias contains control characters", ipc.ErrBadRequest)
		}
	}
	return nil
}
