package daemon

import (
	"fmt"
	"strings"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/ipc"
)

// minPrefixLen keeps very short NodeID prefixes from matching by accident.
const minPrefixLen = 4

type candidate struct {
	id    crypto.NodeID
	alias string
}

// resolvePeer finds the single candidate named by ref: a full NodeID, an
// alias (case-insensitive) or a NodeID prefix of at least minPrefixLen chars.
func resolvePeer(ref string, cands []candidate) (crypto.NodeID, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return crypto.NodeID{}, fmt.Errorf("%w: empty peer reference", ipc.ErrBadRequest)
	}
	if id, err := crypto.ParseNodeID(ref); err == nil {
		for _, c := range cands {
			if c.id == id {
				return id, nil
			}
		}
		return crypto.NodeID{}, ipc.ErrNotFound
	}

	if id, err := unique(cands, func(c candidate) bool {
		return c.alias != "" && strings.EqualFold(c.alias, ref)
	}); err == nil || !isNotFound(err) {
		return id, err
	}
	if len(ref) < minPrefixLen {
		return crypto.NodeID{}, ipc.ErrNotFound
	}
	return unique(cands, func(c candidate) bool { return strings.HasPrefix(c.id.String(), ref) })
}

func unique(cands []candidate, match func(candidate) bool) (crypto.NodeID, error) {
	found := make(map[crypto.NodeID]struct{})
	for _, c := range cands {
		if match(c) {
			found[c.id] = struct{}{}
		}
	}
	switch len(found) {
	case 0:
		return crypto.NodeID{}, ipc.ErrNotFound
	case 1:
		for id := range found {
			return id, nil
		}
	}
	return crypto.NodeID{}, fmt.Errorf("%w: %d peers match", ipc.ErrAmbiguous, len(found))
}

func isNotFound(err error) bool { return err == ipc.ErrNotFound }
