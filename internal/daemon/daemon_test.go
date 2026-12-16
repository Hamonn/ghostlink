package daemon

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/hamonn/ghostlink/internal/clipboard"
	"github.com/hamonn/ghostlink/internal/config"
	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/ipc"
	"github.com/hamonn/ghostlink/pkg/invite"
	"github.com/pion/stun/v3"
	"net"
	"net/netip"
	"slices"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

const (
	testPass    = "correct horse battery staple"
	waitTimeout = 15 * time.Second
)

type homeEnv string

func (h homeEnv) Getenv(k string) string {
	if k == config.EnvHome {
		return string(h)
	}
	return ""
}
func (homeEnv) UserHomeDir() (string, error)   { return "", errors.New("unused") }
func (homeEnv) UserConfigDir() (string, error) { return "", errors.New("unused") }

// newHome returns a short GHOSTLINK_HOME (socket paths must stay < 104 bytes).
func newHome(t *testing.T, withIdentity bool) config.Paths {
	t.Helper()
	dir, err := os.MkdirTemp("", "gld")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	paths, err := config.ResolvePaths(homeEnv(dir))
	if err != nil {
		t.Fatal(err)
	}
	if withIdentity {
		id, err := crypto.GenerateIdentity(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := crypto.SaveIdentity(paths.Keystore, id, []byte(testPass), crypto.WithArgon2Params(1, 8*1024, 1)); err != nil {
			t.Fatal(err)
		}
	}
	return paths
}

type testNode struct {
	paths config.Paths
	d     *Daemon
	c     *ipc.Client
	stop  func()
}

// start runs a daemon on loopback with mDNS off and returns a connected client.
func start(t *testing.T, paths config.Paths) *testNode {
	t.Helper()
	// Tests never touch the real clipboard.
	return startWith(t, paths, func() (clipboard.Backend, error) { return nil, clipboard.ErrUnavailable })
}

func startWith(t *testing.T, paths config.Paths, clip func() (clipboard.Backend, error)) *testNode {
	t.Helper()
	return startConfigured(t, paths, clip, nil)
}

// startConfigured starts a daemon; tests never contact real STUN servers.
func startConfigured(t *testing.T, paths config.Paths, clip func() (clipboard.Backend, error), mutate func(*config.Config)) *testNode {
	t.Helper()
	cfg := config.Default(paths)
	cfg.ListenAddr = "127.0.0.1:0"
	cfg.MDNS = false
	cfg.STUNServers = nil
	if mutate != nil {
		mutate(&cfg)
	}
	d, err := New(Options{
		Paths:      paths,
		Config:     cfg,
		Logger:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		LocalAddrs: func() ([]Addr, error) { return nil, nil },
		Clipboard:  clip,
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	ln, err := ipc.Listen(paths.Socket)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx, ln) }()

	c, err := ipc.Dial(context.Background(), paths.Socket)
	if err != nil {
		cancel()
		t.Fatalf("Dial() error = %v", err)
	}
	stopped := false
	n := &testNode{paths: paths, d: d, c: c}
	n.stop = func() {
		if stopped {
			return
		}
		stopped = true
		_ = c.Close()
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Run() error = %v", err)
		}
	}
	t.Cleanup(n.stop)
	return n
}

func (n *testNode) call(t *testing.T, method string, params, result any) {
	t.Helper()
	if err := n.c.Call(context.Background(), method, params, result); err != nil {
		t.Fatalf("%s error = %v", method, err)
	}
}

func (n *testNode) unlock(t *testing.T) ipc.StatusResult {
	t.Helper()
	n.call(t, ipc.MethodUnlock, ipc.UnlockParams{Passphrase: []byte(testPass)}, nil)
	var st ipc.StatusResult
	n.call(t, ipc.MethodStatus, nil, &st)
	return st
}

func (n *testNode) events(t *testing.T) <-chan ipc.Event {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ev, err := ipc.Subscribe(ctx, n.paths.Socket)
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	return ev
}

func waitEvent(t *testing.T, events <-chan ipc.Event, kind ipc.EventKind, peer string) ipc.Event {
	t.Helper()
	timeout := time.After(waitTimeout)
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				t.Fatalf("event stream closed while waiting for %v", kind)
			}
			if ev.Kind == kind && (peer == "" || ev.Peer == peer) {
				return ev
			}
		case <-timeout:
			t.Fatalf("timed out waiting for %v from %s", kind, peer)
		}
	}
}

func TestStatusWithoutIdentity(t *testing.T) {
	n := start(t, newHome(t, false))

	var st ipc.StatusResult
	n.call(t, ipc.MethodStatus, nil, &st)
	err := n.c.Call(context.Background(), ipc.MethodUnlock, ipc.UnlockParams{Passphrase: []byte("x")}, nil)

	if st.Initialized || st.Unlocked {
		t.Errorf("status = %+v, want uninitialised and locked", st)
	}
	if !errors.Is(err, ipc.ErrNotInitialized) {
		t.Errorf("unlock error = %v, want ErrNotInitialized", err)
	}
}

func TestLockedDaemonRefusesWorkUntilUnlocked(t *testing.T) {
	n := start(t, newHome(t, true))
	ctx := context.Background()

	var st ipc.StatusResult
	n.call(t, ipc.MethodStatus, nil, &st)
	if !st.Initialized || st.Unlocked {
		t.Fatalf("status = %+v, want initialised and locked", st)
	}
	for _, method := range []string{ipc.MethodInvite, ipc.MethodPeers} {
		if err := n.c.Call(ctx, method, nil, nil); !errors.Is(err, ipc.ErrLocked) {
			t.Errorf("%s while locked error = %v, want ErrLocked", method, err)
		}
	}
	if err := n.c.Call(ctx, ipc.MethodUnlock, ipc.UnlockParams{Passphrase: []byte("wrong")}, nil); !errors.Is(err, ipc.ErrBadPassphrase) {
		t.Errorf("unlock(wrong) error = %v, want ErrBadPassphrase", err)
	}

	st = n.unlock(t)

	if !st.Unlocked || st.NodeID == "" || st.ListenAddr == "" {
		t.Errorf("status after unlock = %+v", st)
	}
	if err := n.c.Call(ctx, ipc.MethodUnlock, ipc.UnlockParams{Passphrase: []byte(testPass)}, nil); !errors.Is(err, ipc.ErrAlreadyUnlocked) {
		t.Errorf("second unlock error = %v, want ErrAlreadyUnlocked", err)
	}
}

func TestUnknownMethod(t *testing.T) {
	n := start(t, newHome(t, false))

	err := n.c.Call(context.Background(), "frobnicate", nil, nil)

	if !errors.Is(err, ipc.ErrUnknownMethod) {
		t.Fatalf("error = %v, want ErrUnknownMethod", err)
	}
}

// pair runs the full invite → SAS → confirm flow between a and b.
func pair(t *testing.T, a, b *testNode, aStatus, bStatus ipc.StatusResult) {
	t.Helper()
	aEvents, bEvents := a.events(t), b.events(t)
	var inv ipc.InviteResult
	b.call(t, ipc.MethodInvite, nil, &inv)

	var res ipc.PairResult
	a.call(t, ipc.MethodPair, ipc.PairParams{Invite: inv.Invite, Addr: bStatus.ListenAddr}, &res)

	if res.Peer != bStatus.NodeID || res.AlreadyTrusted {
		t.Fatalf("pair result = %+v, want untrusted peer %s", res, bStatus.NodeID)
	}
	pending := waitEvent(t, bEvents, ipc.EventPeerPending, aStatus.NodeID)
	if pending.SAS == nil || pending.SAS.Digits != res.SAS.Digits || strings.Join(pending.SAS.Words, " ") != strings.Join(res.SAS.Words, " ") {
		t.Fatalf("SAS differs: a sees %+v, b sees %+v", res.SAS, pending.SAS)
	}

	a.call(t, ipc.MethodConfirm, ipc.PeerRef{Peer: res.Peer[:8], Alias: "bob", SAS: &res.SAS}, nil)
	b.call(t, ipc.MethodConfirm, ipc.PeerRef{Peer: aStatus.NodeID, Alias: "alice", SAS: pending.SAS}, nil)

	waitEvent(t, aEvents, ipc.EventPeerAuthenticated, bStatus.NodeID)
	waitEvent(t, bEvents, ipc.EventPeerAuthenticated, aStatus.NodeID)
}

func TestPairingTrustsBothSidesAndSurvivesRestart(t *testing.T) {
	a, b := start(t, newHome(t, true)), start(t, newHome(t, true))
	aStatus, bStatus := a.unlock(t), b.unlock(t)

	pair(t, a, b, aStatus, bStatus)

	var peers ipc.PeersResult
	a.call(t, ipc.MethodPeers, nil, &peers)
	if len(peers.Trusted) != 1 || peers.Trusted[0].NodeID != bStatus.NodeID || peers.Trusted[0].Alias != "bob" || !peers.Trusted[0].Online {
		t.Fatalf("a's peers = %+v, want online bob", peers)
	}
	if len(peers.Pending) != 0 {
		t.Errorf("pending after pairing = %+v", peers.Pending)
	}

	// Restart a: it must reconnect to b on its own from the stored endpoint.
	a.stop()
	a = start(t, a.paths)
	aEvents := a.events(t)
	a.unlock(t)
	waitEvent(t, aEvents, ipc.EventPeerAuthenticated, bStatus.NodeID)

	var st ipc.StatusResult
	a.call(t, ipc.MethodStatus, nil, &st)
	if st.Peers != 1 || st.Online != 1 {
		t.Errorf("status after restart = %+v, want 1 peer online", st)
	}
}

func TestRevokeForgetsPeer(t *testing.T) {
	a, b := start(t, newHome(t, true)), start(t, newHome(t, true))
	aStatus, bStatus := a.unlock(t), b.unlock(t)
	pair(t, a, b, aStatus, bStatus)

	a.call(t, ipc.MethodRevoke, ipc.PeerRef{Peer: "bob"}, nil)

	var peers ipc.PeersResult
	a.call(t, ipc.MethodPeers, nil, &peers)
	if len(peers.Trusted) != 0 {
		t.Fatalf("peers after revoke = %+v", peers.Trusted)
	}
}

func TestPairRejectsWrongNodeAtAddress(t *testing.T) {
	a, b, c := start(t, newHome(t, true)), start(t, newHome(t, true)), start(t, newHome(t, true))
	a.unlock(t)
	bStatus := b.unlock(t)
	c.unlock(t)
	var cInvite ipc.InviteResult
	c.call(t, ipc.MethodInvite, nil, &cInvite)

	err := a.c.Call(context.Background(), ipc.MethodPair, ipc.PairParams{Invite: cInvite.Invite, Addr: bStatus.ListenAddr}, nil)

	if !errors.Is(err, ipc.ErrUnexpectedPeer) {
		t.Fatalf("pair error = %v, want ErrUnexpectedPeer", err)
	}
}

func TestPairRejectsBadInput(t *testing.T) {
	a := start(t, newHome(t, true))
	aStatus := a.unlock(t)
	var own ipc.InviteResult
	a.call(t, ipc.MethodInvite, nil, &own)

	tests := []struct {
		name   string
		params ipc.PairParams
		want   error
	}{
		{"garbage invite", ipc.PairParams{Invite: "ghostlink://v1/nope"}, ipc.ErrBadRequest},
		{"own invite", ipc.PairParams{Invite: own.Invite, Addr: aStatus.ListenAddr}, ipc.ErrBadRequest},
		{"bad addr", ipc.PairParams{Invite: own.Invite, Addr: "nowhere"}, ipc.ErrBadRequest},
		{"no addresses", ipc.PairParams{Invite: own.Invite}, ipc.ErrBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := a.c.Call(context.Background(), ipc.MethodPair, tt.params, nil)
			if !errors.Is(err, tt.want) {
				t.Fatalf("pair error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestRejectEndsPendingPairing(t *testing.T) {
	a, b := start(t, newHome(t, true)), start(t, newHome(t, true))
	aStatus, bStatus := a.unlock(t), b.unlock(t)
	bEvents := b.events(t)
	var inv ipc.InviteResult
	b.call(t, ipc.MethodInvite, nil, &inv)
	a.call(t, ipc.MethodPair, ipc.PairParams{Invite: inv.Invite, Addr: bStatus.ListenAddr}, nil)
	waitEvent(t, bEvents, ipc.EventPeerPending, aStatus.NodeID)

	b.call(t, ipc.MethodReject, ipc.PeerRef{Peer: aStatus.NodeID}, nil)

	waitEvent(t, bEvents, ipc.EventPeerDisconnected, aStatus.NodeID)
	var peers ipc.PeersResult
	b.call(t, ipc.MethodPeers, nil, &peers)
	if len(peers.Pending) != 0 || len(peers.Trusted) != 0 {
		t.Fatalf("peers after reject = %+v", peers)
	}
	err := b.c.Call(context.Background(), ipc.MethodConfirm, ipc.PeerRef{Peer: aStatus.NodeID, SAS: &ipc.SASInfo{}}, nil)
	if !errors.Is(err, ipc.ErrNotFound) {
		t.Fatalf("confirm after reject error = %v, want ErrNotFound", err)
	}
}

func TestConfirmRequiresTheDisplayedSAS(t *testing.T) {
	a, b := start(t, newHome(t, true)), start(t, newHome(t, true))
	a.unlock(t)
	bStatus := b.unlock(t)
	var inv ipc.InviteResult
	b.call(t, ipc.MethodInvite, nil, &inv)
	var res ipc.PairResult
	a.call(t, ipc.MethodPair, ipc.PairParams{Invite: inv.Invite, Addr: bStatus.ListenAddr}, &res)
	ctx := context.Background()

	missing := a.c.Call(ctx, ipc.MethodConfirm, ipc.PeerRef{Peer: res.Peer}, nil)
	wrong := res.SAS
	wrong.Words = append([]string{"zoo"}, wrong.Words[1:]...)
	changed := a.c.Call(ctx, ipc.MethodConfirm, ipc.PeerRef{Peer: res.Peer, SAS: &wrong}, nil)

	if !errors.Is(missing, ipc.ErrBadRequest) {
		t.Errorf("confirm without SAS error = %v, want ErrBadRequest", missing)
	}
	if !errors.Is(changed, ipc.ErrSASChanged) {
		t.Errorf("confirm with a different SAS error = %v, want ErrSASChanged", changed)
	}
	var peers ipc.PeersResult
	a.call(t, ipc.MethodPeers, nil, &peers)
	if len(peers.Trusted) != 0 {
		t.Fatalf("peer trusted despite SAS mismatch: %+v", peers.Trusted)
	}
}

func waitChat(t *testing.T, events <-chan ipc.Event, kind ipc.EventKind, status string) ipc.ChatEntry {
	t.Helper()
	timeout := time.After(waitTimeout)
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				t.Fatalf("event stream closed while waiting for %v", kind)
			}
			if ev.Kind == kind && ev.Chat != nil && (status == "" || ev.Chat.Status == status) {
				return *ev.Chat
			}
		case <-timeout:
			t.Fatalf("timed out waiting for %v %s", kind, status)
		}
	}
}

func TestChatDeliveredLive(t *testing.T) {
	a, b := start(t, newHome(t, true)), start(t, newHome(t, true))
	aStatus, bStatus := a.unlock(t), b.unlock(t)
	pair(t, a, b, aStatus, bStatus)
	aEvents, bEvents := a.events(t), b.events(t)

	var sent ipc.ChatEntry
	a.call(t, ipc.MethodSend, ipc.SendParams{Peer: "bob", Text: "hi bob"}, &sent)

	got := waitChat(t, bEvents, ipc.EventChatMessage, "")
	if got.Text != "hi bob" || got.Peer != aStatus.NodeID || got.Direction != ipc.DirectionIn || got.ID != sent.ID {
		t.Fatalf("bob received %+v, sent %+v", got, sent)
	}
	waitChat(t, aEvents, ipc.EventChatStatus, ipc.StatusDelivered)

	var hist ipc.HistoryResult
	b.call(t, ipc.MethodHistory, ipc.HistoryParams{Peer: "alice"}, &hist)
	if len(hist.Messages) != 1 || hist.Messages[0].Text != "hi bob" {
		t.Fatalf("bob's history = %+v", hist.Messages)
	}
}

func TestChatQueuedWhilePeerOfflineIsDeliveredOnReconnect(t *testing.T) {
	a, b := start(t, newHome(t, true)), start(t, newHome(t, true))
	aStatus, bStatus := a.unlock(t), b.unlock(t)
	pair(t, a, b, aStatus, bStatus)
	aEvents := a.events(t)
	b.stop()
	waitEvent(t, aEvents, ipc.EventPeerDisconnected, bStatus.NodeID)

	var sent ipc.ChatEntry
	a.call(t, ipc.MethodSend, ipc.SendParams{Peer: "bob", Text: "while you were out"}, &sent)
	if sent.Status != ipc.StatusPending {
		t.Fatalf("status while offline = %q, want pending", sent.Status)
	}

	b = start(t, b.paths)
	bEvents := b.events(t)
	b.unlock(t)

	got := waitChat(t, bEvents, ipc.EventChatMessage, "")
	if got.Text != "while you were out" {
		t.Fatalf("bob received %+v", got)
	}
	waitChat(t, aEvents, ipc.EventChatStatus, ipc.StatusDelivered)
	var hist ipc.HistoryResult
	a.call(t, ipc.MethodHistory, ipc.HistoryParams{Peer: "bob"}, &hist)
	if len(hist.Messages) != 1 || hist.Messages[0].Status != ipc.StatusDelivered {
		t.Fatalf("alice's history = %+v", hist.Messages)
	}
}

func TestSendRejectsUnknownPeerAndBadText(t *testing.T) {
	a := start(t, newHome(t, true))
	a.unlock(t)
	ctx := context.Background()

	if err := a.c.Call(ctx, ipc.MethodSend, ipc.SendParams{Peer: "nobody", Text: "x"}, nil); !errors.Is(err, ipc.ErrNotFound) {
		t.Errorf("send to unknown peer error = %v, want ErrNotFound", err)
	}
	if err := a.c.Call(ctx, ipc.MethodHistory, ipc.HistoryParams{Peer: "nobody"}, nil); !errors.Is(err, ipc.ErrNotFound) {
		t.Errorf("history of unknown peer error = %v, want ErrNotFound", err)
	}
}

func TestSendRejectsBlankText(t *testing.T) {
	a, b := start(t, newHome(t, true)), start(t, newHome(t, true))
	aStatus, bStatus := a.unlock(t), b.unlock(t)
	pair(t, a, b, aStatus, bStatus)

	err := a.c.Call(context.Background(), ipc.MethodSend, ipc.SendParams{Peer: "bob", Text: "   "}, nil)

	if !errors.Is(err, ipc.ErrBadRequest) {
		t.Fatalf("send blank error = %v, want ErrBadRequest", err)
	}
}

func waitTransfer(t *testing.T, events <-chan ipc.Event, kind ipc.EventKind) ipc.TransferInfo {
	t.Helper()
	timeout := time.After(waitTimeout)
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				t.Fatalf("event stream closed while waiting for %v", kind)
			}
			if ev.Kind == kind && ev.Transfer != nil {
				return *ev.Transfer
			}
		case <-timeout:
			t.Fatalf("timed out waiting for %v", kind)
		}
	}
}

func TestFileTransferBetweenDaemons(t *testing.T) {
	a, b := start(t, newHome(t, true)), start(t, newHome(t, true))
	aStatus, bStatus := a.unlock(t), b.unlock(t)
	pair(t, a, b, aStatus, bStatus)
	aEvents, bEvents := a.events(t), b.events(t)
	src := filepath.Join(t.TempDir(), "report.pdf")
	content := strings.Repeat("ghostlink ", 200_000)
	if err := os.WriteFile(src, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	var queued ipc.TransferInfo
	a.call(t, ipc.MethodSendFile, ipc.SendFileParams{Peer: "bob", Path: src}, &queued)

	offer := waitTransfer(t, bEvents, ipc.EventTransferOffer)
	if offer.Name != "report.pdf" || offer.Size != uint64(len(content)) || offer.ID != queued.ID {
		t.Fatalf("offer = %+v, queued %+v", offer, queued)
	}
	var list ipc.TransfersResult
	b.call(t, ipc.MethodTransfers, nil, &list)
	if len(list.Transfers) != 1 || list.Transfers[0].State != "pending" {
		t.Fatalf("b's transfers = %+v", list.Transfers)
	}
	b.call(t, ipc.MethodAcceptFile, ipc.TransferRef{ID: offer.ID[:8]}, nil)

	done := waitTransfer(t, bEvents, ipc.EventTransferDone)
	if got, err := os.ReadFile(done.Path); err != nil || string(got) != content {
		t.Fatalf("received %d bytes at %q, %v", len(got), done.Path, err)
	}
	if filepath.Dir(done.Path) != b.paths.Downloads {
		t.Errorf("saved to %q, want inside %q", done.Path, b.paths.Downloads)
	}
	waitTransfer(t, aEvents, ipc.EventTransferDone)
}

func TestDeclinedTransferIsReportedToSender(t *testing.T) {
	a, b := start(t, newHome(t, true)), start(t, newHome(t, true))
	aStatus, bStatus := a.unlock(t), b.unlock(t)
	pair(t, a, b, aStatus, bStatus)
	aEvents, bEvents := a.events(t), b.events(t)
	src := filepath.Join(t.TempDir(), "unwanted.bin")
	if err := os.WriteFile(src, []byte("no thanks"), 0o644); err != nil {
		t.Fatal(err)
	}

	a.call(t, ipc.MethodSendFile, ipc.SendFileParams{Peer: "bob", Path: src}, nil)
	offer := waitTransfer(t, bEvents, ipc.EventTransferOffer)
	b.call(t, ipc.MethodCancelTransfer, ipc.TransferRef{ID: offer.ID}, nil)

	got := waitTransfer(t, aEvents, ipc.EventTransferCancelled)
	if got.ID != offer.ID || got.Reason == "" {
		t.Fatalf("sender saw %+v", got)
	}
}

func TestTransferMethodsRejectBadInput(t *testing.T) {
	a, b := start(t, newHome(t, true)), start(t, newHome(t, true))
	aStatus, bStatus := a.unlock(t), b.unlock(t)
	pair(t, a, b, aStatus, bStatus)
	ctx := context.Background()

	tests := []struct {
		name   string
		method string
		params any
		want   error
	}{
		{"relative path", ipc.MethodSendFile, ipc.SendFileParams{Peer: "bob", Path: "relative.txt"}, ipc.ErrBadRequest},
		{"missing file", ipc.MethodSendFile, ipc.SendFileParams{Peer: "bob", Path: filepath.Join(t.TempDir(), "nope")}, ipc.ErrBadRequest},
		{"unknown peer", ipc.MethodSendFile, ipc.SendFileParams{Peer: "nobody", Path: "/etc/hostname"}, ipc.ErrNotFound},
		{"short id", ipc.MethodAcceptFile, ipc.TransferRef{ID: "ab"}, ipc.ErrBadRequest},
		{"unknown id", ipc.MethodCancelTransfer, ipc.TransferRef{ID: "deadbeef"}, ipc.ErrNoTransfer},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := a.c.Call(ctx, tt.method, tt.params, nil); !errors.Is(err, tt.want) {
				t.Fatalf("%s error = %v, want %v", tt.method, err, tt.want)
			}
		})
	}
}

// memClipboard is an in-memory clipboard; writes are echoed to watchers.
type memClipboard struct {
	mu      sync.Mutex
	written []clipboard.Item
	watch   chan clipboard.Item
}

func newMemClipboard() *memClipboard { return &memClipboard{watch: make(chan clipboard.Item, 16)} }

func (m *memClipboard) Name() string { return "memory" }

func (m *memClipboard) Write(_ context.Context, it clipboard.Item) error {
	m.mu.Lock()
	m.written = append(m.written, it)
	m.mu.Unlock()
	m.watch <- it
	return nil
}

func (m *memClipboard) Watch(ctx context.Context) (<-chan clipboard.Item, error) {
	out := make(chan clipboard.Item)
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case it := <-m.watch:
				select {
				case out <- it:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

func (m *memClipboard) writes() []clipboard.Item {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]clipboard.Item(nil), m.written...)
}

func TestClipboardSyncBetweenDaemons(t *testing.T) {
	aClip, bClip := newMemClipboard(), newMemClipboard()
	a := startWith(t, newHome(t, true), func() (clipboard.Backend, error) { return aClip, nil })
	b := startWith(t, newHome(t, true), func() (clipboard.Backend, error) { return bClip, nil })
	aStatus, bStatus := a.unlock(t), b.unlock(t)
	pair(t, a, b, aStatus, bStatus)
	bEvents := b.events(t)

	var st ipc.ClipboardStatus
	a.call(t, ipc.MethodClipboard, nil, &st)
	if !st.Available || st.Enabled || st.Backend != "memory" {
		t.Fatalf("initial status = %+v, want available and off", st)
	}
	on := true
	a.call(t, ipc.MethodClipboard, ipc.ClipboardParams{Enabled: &on}, &st)
	b.call(t, ipc.MethodClipboard, ipc.ClipboardParams{Enabled: &on}, nil)
	if !st.Enabled {
		t.Fatalf("status after enabling = %+v", st)
	}
	time.Sleep(100 * time.Millisecond) // watchers start

	aClip.watch <- clipboard.Item{MIME: clipboard.MIMEText, Data: []byte("copied on A")}

	timeout := time.After(waitTimeout)
	for {
		select {
		case ev := <-bEvents:
			if ev.Kind != ipc.EventClipboard {
				continue
			}
			if ev.Clipboard.Direction != ipc.DirectionIn || ev.Clipboard.Size != len("copied on A") {
				t.Fatalf("clipboard event = %+v", ev.Clipboard)
			}
			if w := bClip.writes(); len(w) != 1 || string(w[0].Data) != "copied on A" {
				t.Fatalf("B's clipboard = %+v", w)
			}
			time.Sleep(100 * time.Millisecond)
			if w := aClip.writes(); len(w) != 0 {
				t.Fatalf("item echoed back to A: %+v", w)
			}
			return
		case <-timeout:
			t.Fatal("clipboard item did not reach B")
		}
	}
}

func TestClipboardUnavailable(t *testing.T) {
	a := start(t, newHome(t, true))
	a.unlock(t)

	var st ipc.ClipboardStatus
	a.call(t, ipc.MethodClipboard, nil, &st)
	on := true
	err := a.c.Call(context.Background(), ipc.MethodClipboard, ipc.ClipboardParams{Enabled: &on}, nil)

	if st.Available || st.Enabled {
		t.Errorf("status = %+v, want unavailable", st)
	}
	if !errors.Is(err, ipc.ErrNoClipboard) {
		t.Errorf("enabling error = %v, want ErrNoClipboard", err)
	}
}

// fakeSTUN answers Binding requests with mapped.
func fakeSTUN(t *testing.T, mapped netip.AddrPort) string {
	t.Helper()
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req := &stun.Message{Raw: append([]byte(nil), buf[:n]...)}
			if req.Decode() != nil || req.Type != stun.BindingRequest {
				continue
			}
			resp, err := stun.Build(stun.NewTransactionIDSetter(req.TransactionID), stun.BindingSuccess,
				&stun.XORMappedAddress{IP: mapped.Addr().AsSlice(), Port: int(mapped.Port())})
			if err == nil {
				_, _ = conn.WriteToUDP(resp.Raw, from)
			}
		}
	}()
	t.Cleanup(func() { _ = conn.Close(); <-done })
	return conn.LocalAddr().String()
}

func TestPublicAddressFromSTUNReachesStatusInviteAndPeers(t *testing.T) {
	mapped := netip.MustParseAddrPort("203.0.113.9:41000")
	server := fakeSTUN(t, mapped)
	noClip := func() (clipboard.Backend, error) { return nil, clipboard.ErrUnavailable }
	a := startConfigured(t, newHome(t, true), noClip, func(c *config.Config) { c.STUNServers = []string{server} })
	b := start(t, newHome(t, true))
	aStatus, bStatus := a.unlock(t), b.unlock(t)

	deadline := time.Now().Add(waitTimeout)
	for aStatus.PublicAddr != mapped.String() {
		if time.Now().After(deadline) {
			t.Fatalf("status never showed the public address: %+v", aStatus)
		}
		time.Sleep(20 * time.Millisecond)
		a.call(t, ipc.MethodStatus, nil, &aStatus)
	}
	var inv ipc.InviteResult
	a.call(t, ipc.MethodInvite, nil, &inv)
	parsed, err := invite.Parse(inv.Invite)
	if err != nil || parsed.PublicAddr != mapped {
		t.Fatalf("invite public address = %v, %v; want %v", parsed.PublicAddr, err, mapped)
	}

	pair(t, a, b, aStatus, bStatus)

	for {
		var peers ipc.PeersResult
		b.call(t, ipc.MethodPeers, nil, &peers)
		if len(peers.Trusted) == 1 && slices.Contains(peers.Trusted[0].Endpoints, mapped.String()) {
			return
		}
		if time.Now().After(deadline.Add(waitTimeout)) {
			t.Fatalf("b never learned a's public endpoint: %+v", peers.Trusted)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Two devices behind NATs can only meet if both dial at once: each pairs
// with the other's invite at the same moment. Both must end up with one
// verified pairing, whichever connection wins.
func TestSimultaneousPairingFromBothSides(t *testing.T) {
	a, b := start(t, newHome(t, true)), start(t, newHome(t, true))
	aStatus, bStatus := a.unlock(t), b.unlock(t)
	aEvents, bEvents := a.events(t), b.events(t)
	var aInv, bInv ipc.InviteResult
	a.call(t, ipc.MethodInvite, nil, &aInv)
	b.call(t, ipc.MethodInvite, nil, &bInv)

	type outcome struct {
		res ipc.PairResult
		err error
	}
	aDone, bDone := make(chan outcome, 1), make(chan outcome, 1)
	go func() {
		var r ipc.PairResult
		err := a.c.Call(context.Background(), ipc.MethodPair, ipc.PairParams{Invite: bInv.Invite, Addr: bStatus.ListenAddr}, &r)
		aDone <- outcome{r, err}
	}()
	go func() {
		var r ipc.PairResult
		err := b.c.Call(context.Background(), ipc.MethodPair, ipc.PairParams{Invite: aInv.Invite, Addr: aStatus.ListenAddr}, &r)
		bDone <- outcome{r, err}
	}()
	aRes, bRes := <-aDone, <-bDone

	if aRes.err != nil || bRes.err != nil {
		t.Fatalf("pair errors: a = %v, b = %v", aRes.err, bRes.err)
	}
	if aRes.res.SAS.Digits != bRes.res.SAS.Digits {
		t.Fatalf("the two sides see different words: a %+v, b %+v", aRes.res.SAS, bRes.res.SAS)
	}
	a.call(t, ipc.MethodConfirm, ipc.PeerRef{Peer: bStatus.NodeID, Alias: "bob", SAS: &aRes.res.SAS}, nil)
	b.call(t, ipc.MethodConfirm, ipc.PeerRef{Peer: aStatus.NodeID, Alias: "alice", SAS: &bRes.res.SAS}, nil)

	waitEvent(t, aEvents, ipc.EventPeerAuthenticated, bStatus.NodeID)
	waitEvent(t, bEvents, ipc.EventPeerAuthenticated, aStatus.NodeID)
}

// An invite lists addresses from another network (unreachable here) before
// the one that works; pair must not wait for each of them to time out,
// or two devices pairing at once over the internet never meet.
func TestPairDialsInviteAddressesInParallel(t *testing.T) {
	a, b := start(t, newHome(t, true)), start(t, newHome(t, true))
	a.unlock(t)
	bStatus := b.unlock(t)
	var bInv ipc.InviteResult
	b.call(t, ipc.MethodInvite, nil, &bInv)
	inv, err := invite.Parse(bInv.Invite)
	if err != nil {
		t.Fatal(err)
	}
	n, err := a.d.unlocked()
	if err != nil {
		t.Fatal(err)
	}
	blackhole := netip.MustParseAddrPort("192.0.2.1:9") // TEST-NET: never answers
	targets := []netip.AddrPort{blackhole, netip.MustParseAddrPort(bStatus.ListenAddr)}

	began := time.Now()
	s, _, err := n.dialInvite(context.Background(), inv, targets)

	if err != nil || s == nil || s.Peer() != inv.NodeID {
		t.Fatalf("dialInvite() = %v, %v; want b's session", s, err)
	}
	if took := time.Since(began); took > 3*time.Second {
		t.Fatalf("dialInvite took %v: it waited for the unreachable address", took)
	}
}
