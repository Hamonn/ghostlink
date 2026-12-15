package transfer

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamonn/ghostlink/internal/protocol"
	"github.com/hamonn/ghostlink/internal/storage"
)

// dropFirstReply loses the receiver's first completion reply, as if the
// session died right after the file was saved.
type dropFirstReply struct {
	Conn
	dropped *atomic.Bool
}

func (c dropFirstReply) ReadFrame() (protocol.Frame, error) {
	fr, err := c.Conn.ReadFrame()
	if err == nil && fr.Type == protocol.MsgFileComplete && c.dropped.CompareAndSwap(false, true) {
		_ = c.Conn.Close()
		return protocol.Frame{}, errors.New("connection lost")
	}
	return fr, err
}

func TestLostCompletionReplyDoesNotReceiveTwice(t *testing.T) {
	a, b := newSide(t, false), newSide(t, true)
	src, data := randomFile(t, 200_000)
	if _, err := a.svc.Send(bob, src); err != nil {
		t.Fatal(err)
	}
	var dropped atomic.Bool

	link(t, a, bob, b, alice, func(c Conn) Conn { return dropFirstReply{Conn: c, dropped: &dropped} })

	a.rec.wait(t, EventCompleted) // learned from the re-offer
	files, _ := filepath.Glob(filepath.Join(b.downloads, "payload*"))
	if len(files) != 1 {
		t.Fatalf("receiver has %v, want exactly one copy", files)
	}
	if got, _ := os.ReadFile(files[0]); !bytes.Equal(got, data) {
		t.Fatal("content mismatch")
	}
	if list, _ := b.svc.List(); len(list) != 0 {
		t.Errorf("receiver lists %+v; completion receipts should be hidden", list)
	}
}

func TestExtractRejectsDeepPathsAndCountsImplicitDirs(t *testing.T) {
	deep := strings.Repeat("d/", maxPathDepth) + "f.txt"
	long := strings.Repeat("x", 200) + "/"
	loose := Limits{MaxBytes: 1 << 20, MaxEntries: 1 << 20}
	tests := []struct {
		name    string
		entries []entry
		limits  Limits
	}{
		{"too deep", []entry{reg(deep, "x")}, loose},
		{"path too long", []entry{reg(strings.Repeat(long, maxPathBytes/len(long)+1)+"f", "x")}, loose},
		{"implicit dirs count as entries", []entry{reg("a/b/c/d/e/f.txt", "x")}, Limits{MaxBytes: 1 << 20, MaxEntries: 5}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()

			err = Extract(context.Background(), bytes.NewReader(hostileArchive(t, tt.entries)), root, tt.limits)

			if !errors.Is(err, ErrUnsafeArchive) {
				t.Fatalf("Extract() error = %v, want ErrUnsafeArchive", err)
			}
		})
	}
}

func TestExtractStopsWhenContextEnds(t *testing.T) {
	var archive bytes.Buffer
	if _, err := Pack(makeTree(t), &archive); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err = Extract(ctx, bytes.NewReader(archive.Bytes()), root, defaultLimits(int64(archive.Len())))

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Extract() error = %v, want context.Canceled", err)
	}
}

func TestPackSkipsNamesReceiversWouldReject(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("such names cannot be created on Windows")
	}
	src := makeTree(t)
	for _, bad := range []string{`back\slash.txt`, "ctrl\x01.txt", "bidi\u202e.txt"} {
		if err := os.WriteFile(filepath.Join(src, bad), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var archive bytes.Buffer

	skipped, err := Pack(src, &archive)

	if err != nil || skipped != 4 { // three bad names and the symlink
		t.Fatalf("Pack() = %d skipped, %v; want 4", skipped, err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := Extract(context.Background(), bytes.NewReader(archive.Bytes()), root, defaultLimits(int64(archive.Len()))); err != nil {
		t.Fatalf("receiver rejected the packed archive: %v", err)
	}
}

func TestSenderCancelCannotEraseADecline(t *testing.T) {
	b := newSide(t, false)
	id := protocol.ID{0x31}
	offer := &protocol.FileOffer{TransferID: id, Name: "f", Size: 1, Hash: protocol.Hash{1}}
	out, _ := serveRaw(t, b)
	writeMsg(t, out, protocol.MsgFileOffer, offer)
	b.rec.wait(t, EventOffered)
	if err := b.svc.Cancel(id); err != nil {
		t.Fatal(err)
	}
	expect(t, out, protocol.MsgFileCancel)

	c2, _ := serveRaw(t, b)
	writeMsg(t, c2, protocol.MsgFileCancel, &protocol.FileCancel{TransferID: id})
	_ = c2.Close()

	c3, _ := serveRaw(t, b)
	writeMsg(t, c3, protocol.MsgFileOffer, offer)
	expect(t, c3, protocol.MsgFileCancel) // still declined, the user is not asked again
}

func TestServeDropsStreamsThatStaySilent(t *testing.T) {
	b := newSide(t, true)
	b.svc.cfg.FirstFrameTimeout = 50 * time.Millisecond
	_, done := serveRaw(t, b)

	select {
	case <-done:
	case <-time.After(waitTimeout):
		t.Fatal("silent stream kept open")
	}
}

func TestOfferThatDoesNotFitIsDeclined(t *testing.T) {
	b := newSide(t, true)
	b.svc.cfg.FreeSpace = func(string) (uint64, error) { return 100 << 20, nil }
	out, _ := serveRaw(t, b)

	writeMsg(t, out, protocol.MsgFileOffer, &protocol.FileOffer{TransferID: protocol.ID{0x32}, Name: "big.iso", Size: 1 << 30, Hash: protocol.Hash{1}})

	fr := expect(t, out, protocol.MsgFileCancel)
	var m protocol.FileCancel
	if err := protocol.Unmarshal(fr.Payload, &m); err != nil || !strings.Contains(m.Reason, "space") {
		t.Fatalf("reason = %q, %v", m.Reason, err)
	}
}

func TestTombstonesArePrunedByAgeAndCount(t *testing.T) {
	b := newSide(t, false)
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	b.svc.cfg.Now = func() time.Time { return now }
	old := storage.Transfer{ID: protocol.ID{0xaa}, Peer: alice, Direction: storage.Incoming, Name: "old",
		State: storage.TransferCancelled, UpdatedAt: now.Add(-tombstoneTTL - time.Hour)}
	if err := b.store.Transfers.Put(old); err != nil {
		t.Fatal(err)
	}

	for i := range maxTombstonesPerPeer + 5 {
		tr := storage.Transfer{ID: protocol.ID{1, byte(i >> 8), byte(i)}, Peer: alice, Direction: storage.Incoming, Name: "x"}
		if err := b.svc.endIncoming(tr, storage.TransferFailed, "test"); err != nil {
			t.Fatal(err)
		}
	}

	all, _ := b.store.Transfers.List()
	if len(all) != maxTombstonesPerPeer {
		t.Fatalf("%d tombstones kept, want %d", len(all), maxTombstonesPerPeer)
	}
	if _, err := b.store.Transfers.Get(old.ID); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("expired tombstone kept: %v", err)
	}
}

func TestWindowsBadName(t *testing.T) {
	for name, bad := range map[string]bool{
		"report.pdf": false, "CON": true, "con.txt": true, "COM1.log": true, "LPT9": true,
		"a:b": true, "file.": true, "file ": true, "what?.txt": true, `x"y`: true, "CONSOLE.txt": false,
	} {
		if got := windowsBadName(name); got != bad {
			t.Errorf("windowsBadName(%q) = %v, want %v", name, got, bad)
		}
	}
}

func TestIncomingTransfersPerPeerAreCapped(t *testing.T) {
	b := newSide(t, true)
	for i := range maxActivePerPeer {
		if r, _ := b.svc.claimFor(protocol.ID{0x40, byte(i)}, alice, true, func() {}); r == nil {
			t.Fatalf("claim %d refused", i)
		}
	}

	_, reason := b.svc.claimFor(protocol.ID{0x4f}, alice, true, func() {})
	_, otherPeer := b.svc.claimFor(protocol.ID{0x50}, peerID(9), true, func() {})

	if reason == "" {
		t.Error("claim over the per-peer cap was allowed")
	}
	if otherPeer != "" {
		t.Errorf("another peer was refused: %s", otherPeer)
	}
}
