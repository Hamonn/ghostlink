package daemon

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/netip"
	"unicode"
	"unicode/utf8"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/ipc"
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
	inv, err := invite.New(n.id.NoisePublic, addrs, netip.AddrPort{})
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

	// A wrong node at one address (e.g. a reassigned DHCP lease) is never
	// trusted, but the invite's other addresses are still tried.
	var lastErr, mismatch error
	for _, ap := range targets {
		s, err := n.tr.Dial(ctx, ap)
		if err != nil {
			lastErr = err
			continue
		}
		if s.Peer() != inv.NodeID || s.PeerKey() != inv.PublicKey {
			if s.State() != transport.StateAuthenticated { // never drop a trusted peer's live session
				_ = s.Close()
			}
			mismatch = fmt.Errorf("%w: %s answered at %s, invite is for %s", ipc.ErrUnexpectedPeer, s.Peer(), ap, inv.NodeID)
			continue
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
	if err := ctx.Err(); err != nil {
		return ipc.PairResult{}, err
	}
	if mismatch != nil {
		return ipc.PairResult{}, mismatch
	}
	return ipc.PairResult{}, fmt.Errorf("%w: %w", ipc.ErrUnreachable, lastErr)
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
	peers, err := n.store.Peers.List()
	if err != nil {
		return fmt.Errorf("list peers: %w", err)
	}
	cands := make([]candidate, 0, len(peers))
	for _, p := range peers {
		cands = append(cands, candidate{id: p.NodeID, alias: p.Alias})
	}
	id, err := resolvePeer(ref.Peer, cands)
	if err != nil {
		return err
	}
	return n.tr.RevokePeer(id)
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
