package transport

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/storage"
)

// newNodeWith starts a node with a customised config.
func newNodeWith(t *testing.T, mutate func(*Config)) *node {
	t.Helper()
	id, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	n := &node{t: t, id: id, dbPath: filepath.Join(t.TempDir(), "ghostlink.db"), mutate: mutate}
	n.start("127.0.0.1:0")
	return n
}

func TestUnverifiedSessionIsDroppedAfterVerifyTimeout(t *testing.T) {
	// Arrange
	a := newNode(t)
	b := newNodeWith(t, func(c *Config) { c.VerifyTimeout = 200 * time.Millisecond })

	// Act: nobody confirms the SAS.
	if _, err := a.tr.Dial(testCtx(t), b.tr.Addr()); err != nil {
		t.Fatal(err)
	}
	b.waitEvent(EventPeerPending)

	// Assert
	a.waitEvent(EventPeerDisconnected)
	if _, ok := b.tr.Session(a.id.NodeID()); ok {
		t.Fatal("unverified session survived the verify timeout")
	}
}

func TestUnverifiedSessionsAreCapped(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{"global cap", func(c *Config) { c.MaxUnverified = 1 }},
		{"per-IP cap", func(c *Config) { c.MaxUnverifiedPerIP = 1 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange: two strangers from 127.0.0.1.
			b := newNodeWith(t, tt.mutate)
			first, second := newNode(t), newNode(t)
			if _, err := first.tr.Dial(testCtx(t), b.tr.Addr()); err != nil {
				t.Fatal(err)
			}
			b.waitEvent(EventPeerPending)

			// Act
			_, _ = second.tr.Dial(testCtx(t), b.tr.Addr())

			// Assert: the second stranger is turned away, the first survives.
			second.waitEvent(EventPeerDisconnected)
			if _, ok := b.tr.Session(second.id.NodeID()); ok {
				t.Fatal("session beyond the cap was registered")
			}
			if _, ok := b.tr.Session(first.id.NodeID()); !ok {
				t.Fatal("the first unverified session was dropped")
			}
		})
	}
}

func TestEmitNeverBlocksOnStalledConsumer(t *testing.T) {
	tr := &Transport{ctx: context.Background(), events: make(chan Event, 1), log: slog.New(slog.DiscardHandler)}
	done := make(chan struct{})

	go func() {
		for range 10 {
			tr.emit(Event{Kind: EventPeerPending})
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("emit blocked although nobody drains Events()")
	}
}

func TestRevokePeerClosesSessionAndForgetsTrust(t *testing.T) {
	// Arrange
	a, b := newNode(t), newNode(t)
	pairAndVerify(t, a, b)

	// Act
	if err := a.tr.RevokePeer(b.id.NodeID()); err != nil {
		t.Fatalf("RevokePeer() error = %v", err)
	}

	// Assert
	b.waitEvent(EventPeerDisconnected)
	if _, err := a.store.Peers.Get(b.id.NodeID()); !errors.Is(err, storage.ErrNotFound) {
		t.Fatal("revoked peer is still trusted")
	}
	if _, ok := a.tr.Session(b.id.NodeID()); ok {
		t.Fatal("revoked peer still has a live session")
	}
}

func TestAddEndpointsDoesNotPersistUnverifiedAddresses(t *testing.T) {
	// Arrange
	a, b := newNode(t), newNode(t)
	pairAndVerify(t, a, b)
	before, _ := a.store.Peers.Get(b.id.NodeID())
	spoofed := netip.MustParseAddrPort("192.168.77.77:4242")

	// Act
	a.tr.AddEndpoints(b.id.NodeID(), []netip.AddrPort{spoofed})

	// Assert
	after, _ := a.store.Peers.Get(b.id.NodeID())
	if len(after.Endpoints) != len(before.Endpoints) {
		t.Fatalf("endpoints changed from %v to %v", before.Endpoints, after.Endpoints)
	}
	for _, ep := range after.Endpoints {
		if ep == spoofed {
			t.Fatal("mDNS-supplied endpoint was persisted before verification")
		}
	}
}

func TestAddEndpointsIgnoresUntrustedPeer(t *testing.T) {
	a := newNode(t)
	stranger := crypto.NodeID{0x5A}

	a.tr.AddEndpoints(stranger, []netip.AddrPort{netip.MustParseAddrPort("192.168.1.9:4242")})

	if len(a.tr.mgr.candidatesFor(stranger)) != 0 {
		t.Fatal("candidates recorded for an untrusted peer")
	}
}

func TestSessionIsDoneAsSoonAsTerminateStarts(t *testing.T) {
	a, b := newNode(t), newNode(t)
	as, _ := pairAndVerify(t, a, b)

	_ = as.Close()

	if !isDone(as) {
		t.Fatal("isDone() false after Close returned")
	}
}
