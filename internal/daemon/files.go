package daemon

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/hamonn/ghostlink/internal/ipc"
	"github.com/hamonn/ghostlink/internal/protocol"
	"github.com/hamonn/ghostlink/internal/transfer"
)

func (n *node) sendFile(p ipc.SendFileParams) (ipc.TransferInfo, error) {
	peer, err := n.resolveTrusted(p.Peer)
	if err != nil {
		return ipc.TransferInfo{}, err
	}
	info, err := n.files.Send(peer, p.Path)
	switch {
	case errors.Is(err, transfer.ErrBadPath), errors.Is(err, transfer.ErrBadName),
		errors.Is(err, fs.ErrNotExist), errors.Is(err, fs.ErrPermission):
		return ipc.TransferInfo{}, fmt.Errorf("%w: %w", ipc.ErrBadRequest, err)
	case err != nil:
		return ipc.TransferInfo{}, err
	}
	return transferInfo(info), nil
}

func (n *node) transfers() (ipc.TransfersResult, error) {
	list, err := n.files.List()
	if err != nil {
		return ipc.TransfersResult{}, fmt.Errorf("list transfers: %w", err)
	}
	res := ipc.TransfersResult{Transfers: make([]ipc.TransferInfo, 0, len(list))}
	for _, i := range list {
		res.Transfers = append(res.Transfers, transferInfo(i))
	}
	return res, nil
}

func (n *node) decideTransfer(method, ref string) error {
	id, err := n.resolveTransfer(ref)
	if err != nil {
		return err
	}
	if method == ipc.MethodAcceptFile {
		err = n.files.Accept(id)
	} else {
		err = n.files.Cancel(id)
	}
	if errors.Is(err, transfer.ErrNotFound) {
		return fmt.Errorf("%w (it may have finished or is not waiting for a decision)", ipc.ErrNoTransfer)
	}
	return err
}

// resolveTransfer finds the transfer whose hex ID equals or starts with ref
// (at least minPrefixLen characters).
func (n *node) resolveTransfer(ref string) (protocol.ID, error) {
	ref = strings.ToLower(strings.TrimSpace(ref))
	if len(ref) < minPrefixLen {
		return protocol.ID{}, fmt.Errorf("%w: give at least %d characters of the transfer ID", ipc.ErrBadRequest, minPrefixLen)
	}
	list, err := n.files.List()
	if err != nil {
		return protocol.ID{}, fmt.Errorf("list transfers: %w", err)
	}
	var found []protocol.ID
	for _, i := range list {
		if strings.HasPrefix(hex.EncodeToString(i.ID[:]), ref) && !containsID(found, i.ID) {
			found = append(found, i.ID)
		}
	}
	switch len(found) {
	case 0:
		return protocol.ID{}, ipc.ErrNoTransfer
	case 1:
		return found[0], nil
	}
	return protocol.ID{}, fmt.Errorf("%w: %d transfers match %q", ipc.ErrAmbiguous, len(found), ref)
}

func containsID(ids []protocol.ID, id protocol.ID) bool {
	for _, x := range ids {
		if x == id {
			return true
		}
	}
	return false
}
