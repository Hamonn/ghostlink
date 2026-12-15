package clipboard

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/hamonn/ghostlink/internal/crypto"
	"github.com/hamonn/ghostlink/internal/protocol"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

const waitTimeout = 5 * time.Second

var (
	alice = peerID(1)
	bob   = peerID(2)
)

func peerID(b byte) crypto.NodeID {
	var key [crypto.KeySize]byte
	key[0] = b
	return crypto.NodeIDFromPublicKey(key)
}

// fakeClipboard is an in-memory clipboard. Like a real one, writing to it
// is reported to its watchers (the echo the anti-loop logic must ignore).
type fakeClipboard struct {
	mu      sync.Mutex
	written []Item
	watch   chan Item
}

func newFakeClipboard() *fakeClipboard { return &fakeClipboard{watch: make(chan Item, 16)} }

func (f *fakeClipboard) Name() string { return "fake" }

func (f *fakeClipboard) Write(_ context.Context, it Item) error {
	f.mu.Lock()
	f.written = append(f.written, it)
	f.mu.Unlock()
	f.watch <- it // echo
	return nil
}

func (f *fakeClipboard) Watch(ctx context.Context) (<-chan Item, error) {
	out := make(chan Item)
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case it := <-f.watch:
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

// copyLocally simulates the user copying something.
func (f *fakeClipboard) copyLocally(it Item) { f.watch <- it }

func (f *fakeClipboard) writes() []Item {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Item(nil), f.written...)
}

type recorder struct{ ch chan Event }

func (r *recorder) notify(ev Event) {
	select {
	case r.ch <- ev:
	default:
	}
}

type device struct {
	svc  *Service
	clip *fakeClipboard
	rec  *recorder
}

func newDevice(t *testing.T, enabled bool) *device {
	t.Helper()
	clip := newFakeClipboard()
	rec := &recorder{ch: make(chan Event, 64)}
	svc := New(Config{
		Backend: clip, Enabled: enabled, Notify: rec.notify,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); svc.Watch(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return &device{svc: svc, clip: clip, rec: rec}
}

func pipeConns() (Conn, Conn) {
	a, b := net.Pipe()
	return protocol.NewFrameReadWriter(a), protocol.NewFrameReadWriter(b)
}

// link runs from's sending loop towards `to`, serving its streams on to.
func link(t *testing.T, from *device, fromID crypto.NodeID, to *device, toID crypto.NodeID) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	open := func(ctx context.Context) (Conn, error) {
		out, in := pipeConns()
		wg.Go(func() { _ = to.svc.Serve(ctx, fromID, in) })
		return out, nil
	}
	wg.Go(func() { from.svc.Run(ctx, toID, open) })
	t.Cleanup(func() { cancel(); wg.Wait() })
}

func waitWrites(t *testing.T, c *fakeClipboard, n int) []Item {
	t.Helper()
	deadline := time.Now().Add(waitTimeout)
	for {
		if w := c.writes(); len(w) >= n {
			return w
		}
		if time.Now().After(deadline) {
			t.Fatalf("clipboard got %d writes, want %d", len(c.writes()), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func text(s string) Item { return Item{MIME: MIMEText, Data: []byte(s)} }

func TestCopyReachesPeerWithoutEchoingBack(t *testing.T) {
	a, b := newDevice(t, true), newDevice(t, true)
	link(t, a, alice, b, bob)
	link(t, b, bob, a, alice)
	time.Sleep(20 * time.Millisecond) // let the links register

	a.clip.copyLocally(text("hello from A"))

	got := waitWrites(t, b.clip, 1)
	if got[0].MIME != MIMEText || string(got[0].Data) != "hello from A" {
		t.Fatalf("B's clipboard got %+v", got[0])
	}
	time.Sleep(100 * time.Millisecond)
	if w := a.clip.writes(); len(w) != 0 {
		t.Fatalf("item echoed back to A: %+v", w)
	}
	if w := b.clip.writes(); len(w) != 1 {
		t.Fatalf("B written %d times, want once", len(w))
	}
}

func TestImagesSync(t *testing.T) {
	a, b := newDevice(t, true), newDevice(t, true)
	link(t, a, alice, b, bob)
	time.Sleep(20 * time.Millisecond)
	png := smallPNG(t)

	a.clip.copyLocally(Item{MIME: MIMEPNG, Data: png})

	got := waitWrites(t, b.clip, 1)
	if got[0].MIME != MIMEPNG || !bytes.Equal(got[0].Data, png) {
		t.Fatalf("B got %s, %d bytes", got[0].MIME, len(got[0].Data))
	}
}

func TestDisabledDevicesNeitherSendNorApply(t *testing.T) {
	tests := []struct {
		name         string
		aOn, bOn     bool
		wantReceived bool
	}{
		{"both on", true, true, true},
		{"sender off", false, true, false},
		{"receiver off", true, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, b := newDevice(t, tt.aOn), newDevice(t, tt.bOn)
			link(t, a, alice, b, bob)
			time.Sleep(20 * time.Millisecond)

			a.clip.copyLocally(text("maybe"))
			time.Sleep(150 * time.Millisecond)

			if got := len(b.clip.writes()) > 0; got != tt.wantReceived {
				t.Fatalf("received = %v, want %v", got, tt.wantReceived)
			}
		})
	}
}

func TestEnablingAtRuntime(t *testing.T) {
	a, b := newDevice(t, false), newDevice(t, true)
	link(t, a, alice, b, bob)
	if a.svc.Enabled() {
		t.Fatal("starts enabled")
	}

	a.svc.SetEnabled(true)
	time.Sleep(50 * time.Millisecond) // the watcher starts
	a.clip.copyLocally(text("now on"))

	waitWrites(t, b.clip, 1)
	a.svc.SetEnabled(false)
	time.Sleep(50 * time.Millisecond)
	a.clip.copyLocally(text("off again"))
	time.Sleep(150 * time.Millisecond)
	if n := len(b.clip.writes()); n != 1 {
		t.Fatalf("B written %d times after disabling, want 1", n)
	}
}

func TestSensitiveAndOversizedItemsAreNotSent(t *testing.T) {
	a, b := newDevice(t, true), newDevice(t, true)
	link(t, a, alice, b, bob)
	time.Sleep(20 * time.Millisecond)

	a.clip.copyLocally(Item{MIME: MIMEText, Data: []byte("hunter2"), Sensitive: true})
	a.clip.copyLocally(text(strings.Repeat("x", MaxTextBytes+1)))
	a.clip.copyLocally(Item{MIME: "text/html", Data: []byte("<b>x</b>")})
	a.clip.copyLocally(text("fine"))

	got := waitWrites(t, b.clip, 1)
	time.Sleep(100 * time.Millisecond)
	if len(b.clip.writes()) != 1 || string(got[0].Data) != "fine" {
		t.Fatalf("B got %d items, first %q; want only \"fine\"", len(b.clip.writes()), got[0].Data)
	}
}

func TestOnlyChangesWhileLinkedAreSent(t *testing.T) {
	a, b := newDevice(t, true), newDevice(t, true)
	a.clip.copyLocally(text("copied while B was away"))
	time.Sleep(50 * time.Millisecond)

	link(t, a, alice, b, bob)
	time.Sleep(100 * time.Millisecond)

	if n := len(b.clip.writes()); n != 0 {
		t.Fatalf("stale clipboard pushed on connect (%d writes)", n)
	}
}

func clipFrame(t *testing.T, m protocol.ClipSync) protocol.Frame {
	t.Helper()
	p, err := protocol.Marshal(&m)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.Frame{Type: protocol.MsgClipSync, Payload: p}
}

func TestServeRejectsHostileInput(t *testing.T) {
	tests := []struct {
		name  string
		frame protocol.Frame
	}{
		{"wrong type", protocol.Frame{Type: protocol.MsgChatAck, Payload: []byte{0xa0}}},
		{"garbage", protocol.Frame{Type: protocol.MsgClipSync, Payload: []byte{0xff}}},
		{"html", clipFrame(t, protocol.ClipSync{Seq: 1, MIME: "text/html", Data: []byte("x")})},
		{"invalid utf8", clipFrame(t, protocol.ClipSync{Seq: 1, MIME: MIMEText, Data: []byte{0xff}})},
		{"empty", clipFrame(t, protocol.ClipSync{Seq: 1, MIME: MIMEText})},
		{"text too big", clipFrame(t, protocol.ClipSync{Seq: 1, MIME: MIMEText, Data: bytes.Repeat([]byte("x"), MaxTextBytes+1)})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := newDevice(t, true)
			out, in := pipeConns()
			done := make(chan error, 1)
			go func() { done <- b.svc.Serve(context.Background(), alice, in) }()

			go func() { _ = out.WriteFrame(tt.frame) }()

			select {
			case err := <-done:
				if !errors.Is(err, ErrProtocol) {
					t.Fatalf("Serve() error = %v, want ErrProtocol", err)
				}
			case <-time.After(waitTimeout):
				t.Fatal("hostile stream kept open")
			}
			_ = out.Close()
			if n := len(b.clip.writes()); n != 0 {
				t.Fatalf("hostile item written to the clipboard")
			}
		})
	}
}

func TestServeDropsStaleUpdates(t *testing.T) {
	b := newDevice(t, true)
	out, in := pipeConns()
	done := make(chan error, 1)
	go func() { done <- b.svc.Serve(context.Background(), alice, in) }()

	for _, m := range []protocol.ClipSync{
		{Seq: 5, MIME: MIMEText, Data: []byte("newer")},
		{Seq: 3, MIME: MIMEText, Data: []byte("older")},
		{Seq: 6, MIME: MIMEText, Data: []byte("newest")},
	} {
		if err := out.WriteFrame(clipFrame(t, m)); err != nil {
			t.Fatal(err)
		}
	}
	got := waitWrites(t, b.clip, 2)
	_ = out.Close()
	<-done

	if string(got[0].Data) != "newer" || string(got[1].Data) != "newest" || len(b.clip.writes()) != 2 {
		t.Fatalf("applied %+v", b.clip.writes())
	}
}

func TestItemValidation(t *testing.T) {
	tests := []struct {
		item Item
		ok   bool
	}{
		{text("hi"), true},
		{Item{MIME: MIMEPNG, Data: smallPNG(t)}, true},
		{Item{MIME: MIMEPNG, Data: make([]byte, MaxImageBytes+1)}, false},
		{Item{MIME: "application/x-evil", Data: []byte{1}}, false},
		{Item{MIME: MIMEText}, false},
	}
	for _, tt := range tests {
		if err := tt.item.Validate(); (err == nil) != tt.ok {
			t.Errorf("Validate(%s, %d bytes) = %v, want ok=%v", tt.item.MIME, len(tt.item.Data), err, tt.ok)
		}
	}
}
