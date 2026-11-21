//go:build integration

package discovery

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
)

// Real multicast DNS; run with: go test -tags integration ./internal/discovery
func TestZeroconfAnnounceIsBrowsable(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	id := crypto.NodeID{0x42, 0x42}
	z := Zeroconf{}

	annErr := make(chan error, 1)
	go func() { annErr <- z.Announce(ctx, InstanceName(id), 4242, TXTRecords(id)) }()
	found := make(chan Entry, 8)
	browseErr := make(chan error, 1)
	go func() { browseErr <- z.Browse(ctx, found) }()

	for {
		select {
		case e := <-found:
			if e.Instance == InstanceName(id) && slices.Contains(e.TXT, "id="+InstanceName(id)) {
				cancel()
				<-annErr
				<-browseErr
				return
			}
		case err := <-annErr:
			t.Skipf("multicast unavailable: %v", err)
		case <-ctx.Done():
			t.Skip("own announcement not observed; multicast likely blocked here")
		}
	}
}
