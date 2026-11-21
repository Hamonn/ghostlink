package transport

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/storage"
)

// fakeClock fires every timer immediately and records requested delays.
type fakeClock struct {
	mu     sync.Mutex
	delays []time.Duration
}

func (c *fakeClock) after(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.delays = append(c.delays, d)
	c.mu.Unlock()
	ch := make(chan time.Time, 1)
	ch <- time.Time{}
	return ch
}

func (c *fakeClock) recorded() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.delays...)
}

func trustedPeer(t *testing.T, store storage.PeerStore) crypto.NodeID {
	t.Helper()
	id, err := crypto.GenerateIdentity(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := storage.Peer{
		NodeID:     id.NodeID(),
		PublicKey:  id.NoisePublic,
		VerifiedAt: time.Now(),
		Endpoints:  []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9")},
	}
	if err := store.Put(p); err != nil {
		t.Fatal(err)
	}
	return p.NodeID
}

func testManager(peers PeerStore, dial dialFunc, clock *fakeClock, wg *sync.WaitGroup, stableAfter time.Duration) *manager {
	return newManager(managerConfig{
		peers:        peers,
		dial:         dial,
		after:        clock.after,
		now:          time.Now,
		newBackoff:   func() *backoff { return newBackoff(time.Second, time.Minute, noJitter) },
		spawn:        func(f func()) { wg.Go(f) },
		log:          slog.New(slog.DiscardHandler),
		stableAfter:  stableAfter,
		kickInterval: time.Hour,
	})
}

func TestReconnectLoopBackoff(t *testing.T) {
	tests := []struct {
		name        string
		stableAfter time.Duration
		want        []time.Duration // seconds
	}{
		// The 4th attempt connects and the session ends at once.
		{"stable session resets backoff", 0, []time.Duration{1, 2, 4, 1}},
		{"flapping session keeps backing off", time.Hour, []time.Duration{1, 2, 4, 8}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			store := storage.OpenMemory()
			id := trustedPeer(t, store.Peers)
			clock := &fakeClock{}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var wg sync.WaitGroup
			var mu sync.Mutex
			attempts := 0
			dial := func(context.Context, crypto.NodeID, netip.AddrPort) (<-chan struct{}, error) {
				mu.Lock()
				defer mu.Unlock()
				attempts++
				switch {
				case attempts == 4:
					dropped := make(chan struct{})
					close(dropped)
					return dropped, nil
				case attempts >= 6:
					cancel()
				}
				return nil, errors.New("unreachable")
			}
			m := testManager(store.Peers, dial, clock, &wg, tt.stableAfter)

			// Act
			m.ensureLoop(ctx, id)
			wg.Wait()

			// Assert: a delay always follows a dropped session (no hot loop).
			got := clock.recorded()
			if len(got) < len(tt.want) {
				t.Fatalf("delays = %v, want prefix %v s", got, tt.want)
			}
			for i, w := range tt.want {
				if got[i] != w*time.Second {
					t.Fatalf("delays = %v, want prefix %v s", got, tt.want)
				}
			}
		})
	}
}

func TestReconnectLoopStopsWhenPeerIsNoLongerTrusted(t *testing.T) {
	store := storage.OpenMemory()
	id := trustedPeer(t, store.Peers)
	if err := store.Peers.Delete(id); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	dial := func(context.Context, crypto.NodeID, netip.AddrPort) (<-chan struct{}, error) {
		t.Error("dialled an untrusted peer")
		return nil, errors.New("unexpected")
	}
	m := testManager(store.Peers, dial, &fakeClock{}, &wg, 0)

	m.ensureLoop(context.Background(), id)
	wg.Wait() // returns only because the loop exits on its own

	m.ensureLoop(context.Background(), id) // a stopped loop may be restarted
	wg.Wait()
}

func TestConnectTriesStoredEndpointsThenCandidates(t *testing.T) {
	// Arrange
	store := storage.OpenMemory()
	id := trustedPeer(t, store.Peers)
	var mu sync.Mutex
	var tried []netip.AddrPort
	dial := func(_ context.Context, _ crypto.NodeID, ap netip.AddrPort) (<-chan struct{}, error) {
		mu.Lock()
		defer mu.Unlock()
		tried = append(tried, ap)
		return nil, errors.New("unreachable")
	}
	var wg sync.WaitGroup
	m := testManager(store.Peers, dial, &fakeClock{}, &wg, 0)
	cand := netip.MustParseAddrPort("192.168.1.50:4242")
	m.addCandidates(id, []netip.AddrPort{cand, netip.MustParseAddrPort("127.0.0.1:9")})

	// Act
	_, err := m.connect(context.Background(), id)

	// Assert
	if err == nil {
		t.Fatal("connect() succeeded with failing dialer")
	}
	want := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9"), cand}
	if !slices.Equal(tried, want) {
		t.Fatalf("dialled %v, want stored endpoint first then the new candidate %v", tried, want)
	}
	p, _ := store.Peers.Get(id)
	if slices.Contains(p.Endpoints, cand) {
		t.Fatal("unverified candidate endpoint was persisted")
	}
}

func TestCandidatesAreCapped(t *testing.T) {
	var wg sync.WaitGroup
	m := testManager(storage.OpenMemory().Peers, nil, &fakeClock{}, &wg, 0)
	id := crypto.NodeID{7}
	for i := range 3 * maxCandidates {
		m.addCandidates(id, []netip.AddrPort{netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), 1)})
	}

	if got := len(m.candidatesFor(id)); got != maxCandidates {
		t.Fatalf("candidates = %d, want cap %d", got, maxCandidates)
	}
}

func TestKickIsRateLimitedPerPeer(t *testing.T) {
	var wg sync.WaitGroup
	m := testManager(storage.OpenMemory().Peers, nil, &fakeClock{}, &wg, 0)
	id := crypto.NodeID{9}
	kick := make(chan struct{}, 4)
	m.loops[id] = kick

	m.kickLoop(id)
	m.kickLoop(id)
	m.kickLoop(id)

	if len(kick) != 1 {
		t.Fatalf("%d kicks delivered within the interval, want 1", len(kick))
	}
}

func TestKeepNewConnection(t *testing.T) {
	low, high := crypto.NodeID{0x01}, crypto.NodeID{0x02}
	tests := []struct {
		name     string
		new, cur connKey
		want     bool
	}{
		{"cross dial: lower dialer wins (new)", connKey{dialer: low}, connKey{dialer: high}, true},
		{"cross dial: lower dialer wins (cur)", connKey{dialer: high}, connKey{dialer: low}, false},
		// The dialer only redials when it considers the old connection dead,
		// so the newer one must replace a stale survivor on the other side.
		{"same dialer: newer wins", connKey{dialer: high, hash: []byte{9}}, connKey{dialer: high, hash: []byte{1}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := keepNew(tt.new, tt.cur); got != tt.want {
				t.Fatalf("keepNew() = %v, want %v", got, tt.want)
			}
		})
	}
}
