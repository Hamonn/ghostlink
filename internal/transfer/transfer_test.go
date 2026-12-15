package transfer

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/protocol"
	"github.com/hamonn/ghostlink/internal/storage"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

const waitTimeout = 10 * time.Second

var (
	alice = peerID(1)
	bob   = peerID(2)
)

func peerID(b byte) crypto.NodeID {
	var key [crypto.KeySize]byte
	key[0] = b
	return crypto.NodeIDFromPublicKey(key)
}

type recorder struct{ ch chan Event }

func newRecorder() *recorder { return &recorder{ch: make(chan Event, 256)} }

func (r *recorder) notify(ev Event) { r.ch <- ev }

func (r *recorder) wait(t *testing.T, kind EventKind) Event {
	t.Helper()
	timeout := time.After(waitTimeout)
	for {
		select {
		case ev := <-r.ch:
			if ev.Kind == kind {
				return ev
			}
		case <-timeout:
			t.Fatalf("timed out waiting for %v", kind)
		}
	}
}

type side struct {
	svc       *Service
	store     *storage.Store
	rec       *recorder
	downloads string
}

func newSide(t *testing.T, autoAccept bool) *side {
	t.Helper()
	dir := t.TempDir()
	dl, err := OpenDownloads(filepath.Join(dir, "downloads"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dl.Close() })
	st := storage.OpenMemory()
	t.Cleanup(func() { _ = st.Close() })
	rec := newRecorder()
	svc := New(Config{
		Store:         st.Transfers,
		Downloads:     dl,
		StagingDir:    filepath.Join(dir, "staging"),
		AutoAccept:    func(crypto.NodeID) bool { return autoAccept },
		Notify:        rec.notify,
		Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		ChunkSize:     64 << 10,
		PersistEvery:  128 << 10,
		RetryInterval: 100 * time.Millisecond,
	})
	return &side{svc: svc, store: st, rec: rec, downloads: filepath.Join(dir, "downloads")}
}

func pipeConns() (Conn, Conn) {
	a, b := net.Pipe()
	return protocol.NewFrameReadWriter(a), protocol.NewFrameReadWriter(b)
}

// link runs sender's outgoing loop towards `to`, serving every stream it
// opens on receiver (which sees the sender as `from`). wrap, if set, wraps
// the sender's end of each stream.
func link(t *testing.T, sender *side, to crypto.NodeID, receiver *side, from crypto.NodeID, wrap func(Conn) Conn) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	open := func(ctx context.Context) (Conn, error) {
		out, in := pipeConns()
		wg.Go(func() { _ = receiver.svc.Serve(ctx, from, in) })
		if wrap != nil {
			out = wrap(out)
		}
		return out, nil
	}
	wg.Go(func() { sender.svc.Run(ctx, to, open) })
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			wg.Wait()
		})
	}
	t.Cleanup(stop)
	return stop
}

func randomFile(t *testing.T, size int) (string, []byte) {
	t.Helper()
	data := make([]byte, size)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "payload.bin")
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p, data
}

func TestFileTransferWithAutoAccept(t *testing.T) {
	a, b := newSide(t, false), newSide(t, true)
	src, data := randomFile(t, 300_000)

	info, err := a.svc.Send(bob, src)
	if err != nil {
		t.Fatalf("Send() error = %v", err)
	}
	if info.Name != "payload.bin" || info.Size != uint64(len(data)) || info.Direction != storage.Outgoing {
		t.Fatalf("Send() = %+v", info)
	}
	link(t, a, bob, b, alice, nil)

	done := b.rec.wait(t, EventCompleted)
	got, err := os.ReadFile(done.Info.Path)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("received %d bytes at %q, %v", len(got), done.Info.Path, err)
	}
	if filepath.Dir(done.Info.Path) != b.downloads {
		t.Errorf("saved outside downloads: %q", done.Info.Path)
	}
	a.rec.wait(t, EventCompleted)
	if list, _ := a.svc.List(); len(list) != 0 {
		t.Errorf("sender still lists %+v", list)
	}
	if list, _ := b.svc.List(); len(list) != 0 {
		t.Errorf("receiver still lists %+v", list)
	}
}

func TestOfferWaitsForAcceptance(t *testing.T) {
	a, b := newSide(t, false), newSide(t, false)
	src, data := randomFile(t, 10_000)
	if _, err := a.svc.Send(bob, src); err != nil {
		t.Fatal(err)
	}
	link(t, a, bob, b, alice, nil)

	offer := b.rec.wait(t, EventOffered)
	list, _ := b.svc.List()
	if len(list) != 1 || list[0].State != StatePending || list[0].Name != "payload.bin" {
		t.Fatalf("receiver List() = %+v, want one pending offer", list)
	}
	if err := b.svc.Accept(offer.Info.ID); err != nil {
		t.Fatalf("Accept() error = %v", err)
	}

	done := b.rec.wait(t, EventCompleted)
	if got, _ := os.ReadFile(done.Info.Path); !bytes.Equal(got, data) {
		t.Fatal("content mismatch")
	}
	if err := b.svc.Accept(offer.Info.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("Accept() after completion error = %v, want ErrNotFound", err)
	}
}

func TestDeclinedOfferEndsBothSidesAndStaysDeclined(t *testing.T) {
	a, b := newSide(t, false), newSide(t, false)
	src, _ := randomFile(t, 1000)
	info, _ := a.svc.Send(bob, src)
	link(t, a, bob, b, alice, nil)
	offer := b.rec.wait(t, EventOffered)

	if err := b.svc.Cancel(offer.Info.ID); err != nil {
		t.Fatalf("Cancel(pending) error = %v", err)
	}

	ev := a.rec.wait(t, EventCancelled)
	if ev.Info.ID != info.ID || ev.Info.Reason == "" {
		t.Fatalf("sender event = %+v", ev.Info)
	}
	if list, _ := a.svc.List(); len(list) != 0 {
		t.Errorf("sender still lists %+v", list)
	}

	// A re-offer of the same ID (e.g. from a stale sender) is declined at once.
	out, in := pipeConns()
	go func() { _ = b.svc.Serve(context.Background(), alice, in) }()
	defer out.Close()
	writeMsg(t, out, protocol.MsgFileOffer, &protocol.FileOffer{TransferID: info.ID, Name: "payload.bin", Size: 1000, Hash: info.Hash})
	fr, err := out.ReadFrame()
	if err != nil || fr.Type != protocol.MsgFileCancel {
		t.Fatalf("re-offer answered with %v, %v; want FileCancel", fr.Type, err)
	}
}

// cutAfter closes the stream once more than limit chunk bytes went out.
type cutAfter struct {
	Conn
	limit int
	sent  atomic.Int64
}

func (c *cutAfter) WriteFrame(fr protocol.Frame) error {
	if fr.Type == protocol.MsgFileChunk && c.sent.Add(int64(len(fr.Payload))) > int64(c.limit) {
		_ = c.Conn.Close()
		return io.ErrClosedPipe
	}
	return c.Conn.WriteFrame(fr)
}

func TestInterruptedTransferResumes(t *testing.T) {
	a, b := newSide(t, false), newSide(t, true)
	src, data := randomFile(t, 1_000_000)
	info, _ := a.svc.Send(bob, src)

	stop := link(t, a, bob, b, alice, func(c Conn) Conn { return &cutAfter{Conn: c, limit: 600_000} })
	waitFor(t, func() bool {
		rec, err := b.store.Transfers.Get(info.ID)
		return err == nil && rec.Offset >= 256<<10
	})
	stop()
	rec, _ := b.store.Transfers.Get(info.ID)
	saved := rec.Offset
	if saved == 0 || saved >= uint64(len(data)) {
		t.Fatalf("saved offset = %d, want partial progress", saved)
	}

	link(t, a, bob, b, alice, nil)

	var started Event
	for started.Info.Offset == 0 {
		started = b.rec.wait(t, EventStarted)
	}
	if started.Info.Offset != saved {
		t.Errorf("resumed at %d, want saved offset %d", started.Info.Offset, saved)
	}
	done := b.rec.wait(t, EventCompleted)
	if got, _ := os.ReadFile(done.Info.Path); !bytes.Equal(got, data) {
		t.Fatal("resumed content mismatch")
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitTimeout)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDirectoryTransfer(t *testing.T) {
	a, b := newSide(t, false), newSide(t, true)
	src := makeTree(t)

	info, err := a.svc.Send(bob, src)
	if err != nil || !info.IsDir || info.Name != "project" {
		t.Fatalf("Send(dir) = %+v, %v", info, err)
	}
	link(t, a, bob, b, alice, nil)

	done := b.rec.wait(t, EventCompleted)
	if got, err := os.ReadFile(filepath.Join(done.Info.Path, "src", "deep", "x", "y.txt")); err != nil || len(got) != 100_000 {
		t.Fatalf("extracted file: %d bytes, %v", len(got), err)
	}
	a.rec.wait(t, EventCompleted)
	if entries, _ := os.ReadDir(a.svc.cfg.StagingDir); len(entries) != 0 {
		t.Errorf("staging archive left behind: %v", entries)
	}
}

func TestChangedSourceFailsHashCheck(t *testing.T) {
	a, b := newSide(t, false), newSide(t, true)
	src, data := randomFile(t, 50_000)
	if _, err := a.svc.Send(bob, src); err != nil {
		t.Fatal(err)
	}
	data[100] ^= 0xff // same size, different content
	if err := os.WriteFile(src, data, 0o644); err != nil {
		t.Fatal(err)
	}

	link(t, a, bob, b, alice, nil)

	if ev := b.rec.wait(t, EventFailed); ev.Info.Reason == "" {
		t.Error("receiver failure has no reason")
	}
	a.rec.wait(t, EventFailed)
	if entries, _ := os.ReadDir(b.downloads); len(entries) != 1 { // only the partial dir
		t.Errorf("downloads after failed transfer: %v", entries)
	}
	list, _ := a.svc.List()
	if len(list) != 1 || list[0].State != StateFailed {
		t.Fatalf("sender List() = %+v, want one failed transfer", list)
	}
	if err := a.svc.Cancel(list[0].ID); err != nil { // dismiss it
		t.Fatal(err)
	}
	if list, _ := a.svc.List(); len(list) != 0 {
		t.Errorf("failed transfer not dismissed: %+v", list)
	}
}

func writeMsg(t *testing.T, c Conn, typ protocol.MsgType, v any) {
	t.Helper()
	payload, err := protocol.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.WriteFrame(protocol.Frame{Type: typ, Payload: payload}); err != nil {
		t.Fatal(err)
	}
}

func TestServeRejectsProtocolViolations(t *testing.T) {
	id := protocol.ID{9}
	offer := &protocol.FileOffer{TransferID: id, Name: "f.bin", Size: 10, Hash: hashOf([]byte("0123456789"))}
	tests := []struct {
		name  string
		frame func(t *testing.T, c Conn)
	}{
		{"chunk at wrong offset", func(t *testing.T, c Conn) {
			writeMsg(t, c, protocol.MsgFileChunk, &protocol.FileChunk{TransferID: id, Offset: 5, Data: []byte("x")})
		}},
		{"chunk past the end", func(t *testing.T, c Conn) {
			writeMsg(t, c, protocol.MsgFileChunk, &protocol.FileChunk{TransferID: id, Offset: 0, Data: make([]byte, 11)})
		}},
		{"chunk for another transfer", func(t *testing.T, c Conn) {
			writeMsg(t, c, protocol.MsgFileChunk, &protocol.FileChunk{TransferID: protocol.ID{1}, Offset: 0, Data: []byte("x")})
		}},
		{"complete before all data", func(t *testing.T, c Conn) {
			writeMsg(t, c, protocol.MsgFileComplete, &protocol.FileComplete{TransferID: id, Hash: offer.Hash})
		}},
		{"unexpected message", func(t *testing.T, c Conn) {
			writeMsg(t, c, protocol.MsgChatAck, &protocol.ChatAck{ID: id})
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newSide(t, true)
			out, in := pipeConns()
			done := make(chan error, 1)
			go func() { done <- b.svc.Serve(context.Background(), alice, in) }()
			writeMsg(t, out, protocol.MsgFileOffer, offer)
			if fr, err := out.ReadFrame(); err != nil || fr.Type != protocol.MsgFileAccept {
				t.Fatalf("offer answered with %v, %v", fr.Type, err)
			}

			go tt.frame(t, out)

			select {
			case err := <-done:
				if !errors.Is(err, ErrProtocol) {
					t.Fatalf("Serve() error = %v, want ErrProtocol", err)
				}
			case <-time.After(waitTimeout):
				t.Fatal("Serve kept a violating stream open")
			}
			_ = out.Close()
			if entries, _ := os.ReadDir(b.downloads); len(entries) != 1 {
				t.Errorf("downloads after violation: %v", entries)
			}
		})
	}
}

func TestOfferWithUnusableNameIsDeclined(t *testing.T) {
	b := newSide(t, true)
	out, in := pipeConns()
	go func() { _ = b.svc.Serve(context.Background(), alice, in) }()
	defer out.Close()

	writeMsg(t, out, protocol.MsgFileOffer, &protocol.FileOffer{TransferID: protocol.ID{3}, Name: "..", Size: 1, Hash: protocol.Hash{1}})

	if fr, err := out.ReadFrame(); err != nil || fr.Type != protocol.MsgFileCancel {
		t.Fatalf("got %v, %v; want FileCancel", fr.Type, err)
	}
}

func TestCancelWhileQueuedTellsReceiverOnNextLink(t *testing.T) {
	a, b := newSide(t, false), newSide(t, true)
	src, _ := randomFile(t, 1000)
	info, _ := a.svc.Send(bob, src)

	if err := a.svc.Cancel(info.ID); err != nil {
		t.Fatalf("Cancel(queued) error = %v", err)
	}
	list, _ := a.svc.List()
	if len(list) != 1 || list[0].State != StateCancelled {
		t.Fatalf("List() after cancel = %+v", list)
	}
	link(t, a, bob, b, alice, nil)

	waitFor(t, func() bool { l, _ := a.svc.List(); return len(l) == 0 })
	if entries, _ := os.ReadDir(b.downloads); len(entries) != 1 {
		t.Errorf("receiver got files for a cancelled transfer: %v", entries)
	}
}

func TestPendingOffersPerPeerAreCapped(t *testing.T) {
	b := newSide(t, false)
	var conns []Conn
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	for i := range maxPendingPerPeer {
		out, in := pipeConns()
		conns = append(conns, out)
		go func() { _ = b.svc.Serve(context.Background(), alice, in) }()
		writeMsg(t, out, protocol.MsgFileOffer, &protocol.FileOffer{TransferID: protocol.ID{byte(i + 1)}, Name: "f", Size: 1, Hash: protocol.Hash{1}})
		b.rec.wait(t, EventOffered)
	}
	out, in := pipeConns()
	conns = append(conns, out)
	go func() { _ = b.svc.Serve(context.Background(), alice, in) }()

	writeMsg(t, out, protocol.MsgFileOffer, &protocol.FileOffer{TransferID: protocol.ID{0xff}, Name: "f", Size: 1, Hash: protocol.Hash{1}})

	if fr, err := out.ReadFrame(); err != nil || fr.Type != protocol.MsgFileCancel {
		t.Fatalf("offer over the cap answered with %v, %v; want FileCancel", fr.Type, err)
	}
	for _, c := range conns { // closing the senders resolves their pending offers
		_ = c.Close()
	}
	conns = nil
}

func TestSendValidation(t *testing.T) {
	a := newSide(t, false)
	if _, err := a.svc.Send(bob, filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("Send(missing file) succeeded")
	}
	if _, err := a.svc.Send(bob, "relative/path"); !errors.Is(err, ErrBadPath) {
		t.Errorf("Send(relative) error = %v, want ErrBadPath", err)
	}
	if err := a.svc.Cancel(protocol.ID{0x55}); !errors.Is(err, ErrNotFound) {
		t.Errorf("Cancel(unknown) error = %v, want ErrNotFound", err)
	}
}

// slowConn delays every chunk so a transfer stays in flight.
type slowConn struct{ Conn }

func (c slowConn) WriteFrame(fr protocol.Frame) error {
	if fr.Type == protocol.MsgFileChunk {
		time.Sleep(20 * time.Millisecond)
	}
	return c.Conn.WriteFrame(fr)
}

func noPartials(t *testing.T, s *side) {
	t.Helper()
	waitFor(t, func() bool {
		entries, err := os.ReadDir(filepath.Join(s.downloads, partialDir))
		return err == nil && len(entries) == 0
	})
}

func TestReceiverCancelsRunningTransfer(t *testing.T) {
	a, b := newSide(t, false), newSide(t, true)
	src, _ := randomFile(t, 2_000_000)
	info, _ := a.svc.Send(bob, src)
	link(t, a, bob, b, alice, func(c Conn) Conn { return slowConn{c} })
	b.rec.wait(t, EventStarted)

	if err := b.svc.Cancel(info.ID); err != nil {
		t.Fatalf("Cancel(active) error = %v", err)
	}

	b.rec.wait(t, EventCancelled)
	noPartials(t, b)
	a.rec.wait(t, EventCancelled) // learned on the sender's next attempt
	waitFor(t, func() bool { l, _ := a.svc.List(); return len(l) == 0 })
}

func TestSenderCancelsRunningTransfer(t *testing.T) {
	a, b := newSide(t, false), newSide(t, true)
	src, _ := randomFile(t, 2_000_000)
	info, _ := a.svc.Send(bob, src)
	link(t, a, bob, b, alice, func(c Conn) Conn { return slowConn{c} })
	b.rec.wait(t, EventStarted)

	if err := a.svc.Cancel(info.ID); err != nil {
		t.Fatalf("Cancel(active) error = %v", err)
	}

	b.rec.wait(t, EventCancelled)
	noPartials(t, b)
	waitFor(t, func() bool { l, _ := a.svc.List(); return len(l) == 0 })
	waitFor(t, func() bool { l, _ := b.svc.List(); return len(l) == 0 })
}

func TestPausedIncomingTransferCanBeCancelled(t *testing.T) {
	a, b := newSide(t, false), newSide(t, true)
	src, _ := randomFile(t, 1_000_000)
	info, _ := a.svc.Send(bob, src)
	stop := link(t, a, bob, b, alice, func(c Conn) Conn { return &cutAfter{Conn: c, limit: 400_000} })
	waitFor(t, func() bool { tr, err := b.store.Transfers.Get(info.ID); return err == nil && tr.Offset > 0 })
	stop()
	list, _ := b.svc.List()
	if len(list) != 1 || list[0].State != StatePaused {
		t.Fatalf("receiver List() = %+v, want one paused transfer", list)
	}

	if err := b.svc.Cancel(info.ID); err != nil {
		t.Fatalf("Cancel(paused) error = %v", err)
	}

	noPartials(t, b)
	if list, _ := b.svc.List(); len(list) != 0 {
		t.Errorf("cancelled transfer still listed: %+v", list)
	}
	link(t, a, bob, b, alice, nil) // the sender's re-offer is declined
	a.rec.wait(t, EventCancelled)
}

func TestListShowsQueuedOutgoing(t *testing.T) {
	a := newSide(t, false)
	src, _ := randomFile(t, 10)
	info, _ := a.svc.Send(bob, src)

	list, err := a.svc.List()

	if err != nil || len(list) != 1 || list[0].ID != info.ID || list[0].State != StateQueued {
		t.Fatalf("List() = %+v, %v", list, err)
	}
}

// serveRaw runs b.Serve on a fresh stream and returns the sender's end.
func serveRaw(t *testing.T, b *side) (Conn, <-chan error) {
	t.Helper()
	out, in := pipeConns()
	done := make(chan error, 1)     // the result, for tests that want it
	finished := make(chan struct{}) // for cleanup, which must not steal it
	go func() {
		defer close(finished)
		done <- b.svc.Serve(context.Background(), alice, in)
	}()
	t.Cleanup(func() { _ = out.Close(); <-finished })
	return out, done
}

func expect(t *testing.T, c Conn, want protocol.MsgType) protocol.Frame {
	t.Helper()
	fr, err := c.ReadFrame()
	if err != nil || fr.Type != want {
		t.Fatalf("got %v, %v; want %v", fr.Type, err, want)
	}
	return fr
}

func TestSenderAbortOnTheSameStreamDiscardsPartialData(t *testing.T) {
	b := newSide(t, true)
	data := []byte("0123456789")
	id := protocol.ID{0x21}
	out, _ := serveRaw(t, b)

	writeMsg(t, out, protocol.MsgFileOffer, &protocol.FileOffer{TransferID: id, Name: "f.bin", Size: 10, Hash: hashOf(data)})
	expect(t, out, protocol.MsgFileAccept)
	writeMsg(t, out, protocol.MsgFileChunk, &protocol.FileChunk{TransferID: id, Offset: 0, Data: data[:4]})
	writeMsg(t, out, protocol.MsgFileCancel, &protocol.FileCancel{TransferID: id, Reason: "changed my mind"})

	if ev := b.rec.wait(t, EventCancelled); ev.Info.ID != id {
		t.Fatalf("cancelled %v, want %v", ev.Info.ID, id)
	}
	noPartials(t, b)
	if _, err := b.store.Transfers.Get(id); !errors.Is(err, storage.ErrNotFound) {
		t.Errorf("record kept after sender abort: %v", err)
	}
}

func TestReofferThatDiffersFromPartialIsDeclined(t *testing.T) {
	b := newSide(t, true)
	id := protocol.ID{0x22}
	data := []byte("0123456789")
	out, _ := serveRaw(t, b)
	writeMsg(t, out, protocol.MsgFileOffer, &protocol.FileOffer{TransferID: id, Name: "f.bin", Size: 10, Hash: hashOf(data)})
	expect(t, out, protocol.MsgFileAccept)
	writeMsg(t, out, protocol.MsgFileChunk, &protocol.FileChunk{TransferID: id, Offset: 0, Data: data[:4]})
	_ = out.Close() // interrupted with 4 bytes stored
	waitFor(t, func() bool { l, _ := b.svc.List(); return len(l) == 1 && l[0].State == StatePaused })

	out2, _ := serveRaw(t, b)
	writeMsg(t, out2, protocol.MsgFileOffer, &protocol.FileOffer{TransferID: id, Name: "f.bin", Size: 99, Hash: hashOf(data)})

	expect(t, out2, protocol.MsgFileCancel)
}

func TestUnsafeDirectoryArchiveFailsTransfer(t *testing.T) {
	b := newSide(t, true)
	id := protocol.ID{0x23}
	archive := hostileArchive(t, []entry{reg("../escape.txt", "x")})
	out, _ := serveRaw(t, b)

	writeMsg(t, out, protocol.MsgFileOffer, &protocol.FileOffer{TransferID: id, Name: "dir", Size: uint64(len(archive)), IsDir: true, Hash: hashOf(archive)})
	expect(t, out, protocol.MsgFileAccept)
	writeMsg(t, out, protocol.MsgFileChunk, &protocol.FileChunk{TransferID: id, Offset: 0, Data: archive})
	writeMsg(t, out, protocol.MsgFileComplete, &protocol.FileComplete{TransferID: id, Hash: hashOf(archive)})

	fr := expect(t, out, protocol.MsgFileCancel)
	var m protocol.FileCancel
	if err := protocol.Unmarshal(fr.Payload, &m); err != nil || m.Reason != "unsafe directory archive" {
		t.Fatalf("cancel reason = %q, %v", m.Reason, err)
	}
	b.rec.wait(t, EventFailed)
	if entries, _ := os.ReadDir(b.downloads); len(entries) != 1 {
		t.Errorf("downloads after unsafe archive: %v", entries)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(b.downloads), "escape.txt")); err == nil {
		t.Fatal("archive escaped the downloads directory")
	}
}

func TestEarlyAnswerFromReceiver(t *testing.T) {
	payload, _ := protocol.Marshal(&protocol.FileCancel{TransferID: protocol.ID{1}, Reason: "stop\x1b[2J"})
	var rc *remoteCancel
	err := earlyAnswer(readResult{fr: protocol.Frame{Type: protocol.MsgFileCancel, Payload: payload}})
	if !errors.As(err, &rc) || rc.reason != "stop[2J" || rc.Error() == "" {
		t.Fatalf("earlyAnswer(cancel) = %v", err)
	}
	if err := earlyAnswer(readResult{fr: protocol.Frame{Type: protocol.MsgChatAck}}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("earlyAnswer(other) = %v, want ErrProtocol", err)
	}
	if err := earlyAnswer(readResult{err: io.EOF}); !errors.Is(err, io.EOF) {
		t.Fatalf("earlyAnswer(err) = %v, want io.EOF", err)
	}
}

// A failed transfer is announced just before its run has wound down;
// dismissing it in that window must still delete it.
func TestDismissFailedTransferWhileItsRunWindsDown(t *testing.T) {
	a := newSide(t, false)
	src, _ := randomFile(t, 1000)
	info, err := a.svc.Send(bob, src) // bob is offline: queued
	if err != nil {
		t.Fatal(err)
	}
	tr, err := a.svc.cfg.Store.Get(info.ID)
	if err != nil {
		t.Fatal(err)
	}
	tr.State = storage.TransferFailed
	if err := a.svc.cfg.Store.Put(tr); err != nil {
		t.Fatal(err)
	}
	r, _ := a.svc.claimFor(tr.ID, bob, false, func() {}) // the run, still winding down
	if r == nil {
		t.Fatal("could not simulate a running attempt")
	}
	defer a.svc.release(tr.ID)

	if err := a.svc.Cancel(tr.ID); err != nil {
		t.Fatal(err)
	}

	if list, _ := a.svc.List(); len(list) != 0 {
		t.Errorf("failed transfer not dismissed: %+v", list)
	}
}
