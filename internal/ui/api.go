// Package ui is the GhostLink terminal UI: a Bubble Tea client of the
// daemon. It reaches the daemon only through API (the ipc socket in
// production, a fake in tests) and its event stream.
package ui

import (
	"context"

	"github.com/hamonn/ghostlink/internal/ipc"
)

// API is what the UI needs from the daemon.
type API interface {
	Status(ctx context.Context) (ipc.StatusResult, error)
	Peers(ctx context.Context) (ipc.PeersResult, error)
	History(ctx context.Context, peer string) ([]ipc.ChatEntry, error)
	Send(ctx context.Context, peer, text string) error
	// SendFile queues the file or directory at path (absolute) for peer.
	SendFile(ctx context.Context, peer, path string) (ipc.TransferInfo, error)
	Transfers(ctx context.Context) ([]ipc.TransferInfo, error)
	AcceptFile(ctx context.Context, id string) error
	CancelTransfer(ctx context.Context, id string) error
	Confirm(ctx context.Context, peer string, sas ipc.SASInfo) error
	Reject(ctx context.Context, peer string) error
	Invite(ctx context.Context) (string, error)
	// SetClipboard switches clipboard sync when on is non-nil and returns
	// the resulting status.
	SetClipboard(ctx context.Context, on *bool) (ipc.ClipboardStatus, error)
}

// IPCAPI implements API over a daemon connection.
type IPCAPI struct{ c *ipc.Client }

// NewIPCAPI wraps c.
func NewIPCAPI(c *ipc.Client) *IPCAPI { return &IPCAPI{c: c} }

func (a *IPCAPI) Status(ctx context.Context) (ipc.StatusResult, error) {
	var r ipc.StatusResult
	err := a.c.Call(ctx, ipc.MethodStatus, nil, &r)
	return r, err
}

func (a *IPCAPI) Peers(ctx context.Context) (ipc.PeersResult, error) {
	var r ipc.PeersResult
	err := a.c.Call(ctx, ipc.MethodPeers, nil, &r)
	return r, err
}

func (a *IPCAPI) History(ctx context.Context, peer string) ([]ipc.ChatEntry, error) {
	var r ipc.HistoryResult
	err := a.c.Call(ctx, ipc.MethodHistory, ipc.HistoryParams{Peer: peer}, &r)
	return r.Messages, err
}

func (a *IPCAPI) Send(ctx context.Context, peer, text string) error {
	return a.c.Call(ctx, ipc.MethodSend, ipc.SendParams{Peer: peer, Text: text}, nil)
}

func (a *IPCAPI) SendFile(ctx context.Context, peer, path string) (ipc.TransferInfo, error) {
	var r ipc.TransferInfo
	err := a.c.Call(ctx, ipc.MethodSendFile, ipc.SendFileParams{Peer: peer, Path: path}, &r)
	return r, err
}

func (a *IPCAPI) Transfers(ctx context.Context) ([]ipc.TransferInfo, error) {
	var r ipc.TransfersResult
	err := a.c.Call(ctx, ipc.MethodTransfers, nil, &r)
	return r.Transfers, err
}

func (a *IPCAPI) AcceptFile(ctx context.Context, id string) error {
	return a.c.Call(ctx, ipc.MethodAcceptFile, ipc.TransferRef{ID: id}, nil)
}

func (a *IPCAPI) CancelTransfer(ctx context.Context, id string) error {
	return a.c.Call(ctx, ipc.MethodCancelTransfer, ipc.TransferRef{ID: id}, nil)
}

func (a *IPCAPI) Confirm(ctx context.Context, peer string, sas ipc.SASInfo) error {
	return a.c.Call(ctx, ipc.MethodConfirm, ipc.PeerRef{Peer: peer, SAS: &sas}, nil)
}

func (a *IPCAPI) Reject(ctx context.Context, peer string) error {
	return a.c.Call(ctx, ipc.MethodReject, ipc.PeerRef{Peer: peer}, nil)
}

func (a *IPCAPI) Invite(ctx context.Context) (string, error) {
	var r ipc.InviteResult
	err := a.c.Call(ctx, ipc.MethodInvite, nil, &r)
	return r.Invite, err
}

func (a *IPCAPI) SetClipboard(ctx context.Context, on *bool) (ipc.ClipboardStatus, error) {
	var r ipc.ClipboardStatus
	err := a.c.Call(ctx, ipc.MethodClipboard, ipc.ClipboardParams{Enabled: on}, &r)
	return r, err
}
