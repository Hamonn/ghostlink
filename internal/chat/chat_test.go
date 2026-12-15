package chat

import (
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
	"github.com/hamonn/ghostlink/internal/storage"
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

// recorder collects events.
type recorder struct {
	ch chan Event
}

func newRecorder() *recorder { return &recorder{ch: make(chan Event, 64)} }

func (r *recorder) notify(ev Event) { r.ch <- ev }

func (r *recorder) wait(t *testing.T, kind EventKind, status storage.ChatStatus) Event {
	t.Helper()
	timeout := time.After(waitTimeout)
	for {
		select {
		case ev := <-r.ch:
			if ev.Kind == kind && (status == 0 || ev.Message.Status == status) {
				return ev
			}
		case <-timeout:
			t.Fatalf("timed out waiting for %v/%v", kind, status)
		}
	}
}

func newService(t *testing.T, rec *recorder) (*Service, *storage.Store) {
	t.Helper()
	st := storage.OpenMemory()
	t.Cleanup(func() { _ = st.Close() })
	svc := New(Config{
		Store:  st.Chat,
		Notify: rec.notify,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	return svc, st
}

// pipeConns returns two connected frame streams.
func pipeConns() (Conn, Conn) {
	a, b := net.Pipe()
	return protocol.NewFrameReadWriter(a), protocol.NewFrameReadWriter(b)
}

// link wires sender's link for peer `to` to receiver's Serve for peer `from`
// and runs both until the test ends.
func link(t *testing.T, sender *Service, to crypto.NodeID, receiver *Service, from crypto.NodeID) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	out, in := pipeConns()
	var wg sync.WaitGroup
	wg.Go(func() {
		_ = sender.Run(ctx, to, func(context.Context) (Conn, error) { return out, nil })
	})
	wg.Go(func() { _ = receiver.Serve(ctx, from, in) })
	t.Cleanup(func() {
		cancel()
		_ = out.Close()
		_ = in.Close()
		wg.Wait()
	})
}

func TestSendWhileOfflineIsDeliveredWhenLinked(t *testing.T) {
	aliceRec, bobRec := newRecorder(), newRecorder()
	a, aStore := newService(t, aliceRec)
	b, bStore := newService(t, bobRec)

	msg, err := a.Send(bob, "hello bob")
	if err != nil {
		t.Fatalf("Send() error = %v", err)
	}
	if msg.Status != storage.StatusPending || msg.Direction != storage.Outgoing {
		t.Fatalf("Send() = %+v, want pending outgoing", msg)
	}

	link(t, a, bob, b, alice)

	got := bobRec.wait(t, EventReceived, 0)
	if got.Message.Text != "hello bob" || got.Message.Peer != alice || got.Message.ID != msg.ID {
		t.Fatalf("received %+v", got.Message)
	}
	aliceRec.wait(t, EventStatus, storage.StatusDelivered)

	hist, _ := aStore.Chat.History(bob, time.Time{}, 0)
	if len(hist) != 1 || hist[0].Status != storage.StatusDelivered {
		t.Errorf("alice history = %+v, want one delivered message", hist)
	}
	bHist, _ := bStore.Chat.History(alice, time.Time{}, 0)
	if len(bHist) != 1 || bHist[0].Direction != storage.Incoming {
		t.Errorf("bob history = %+v, want one incoming message", bHist)
	}
}

func TestSendWhileLinkedIsDeliveredInOrder(t *testing.T) {
	aliceRec, bobRec := newRecorder(), newRecorder()
	a, _ := newService(t, aliceRec)
	b, bStore := newService(t, bobRec)
	link(t, a, bob, b, alice)

	for _, text := range []string{"one", "two", "three"} {
		if _, err := a.Send(bob, text); err != nil {
			t.Fatal(err)
		}
	}

	var texts []string
	for range 3 {
		texts = append(texts, bobRec.wait(t, EventReceived, 0).Message.Text)
	}
	if strings.Join(texts, ",") != "one,two,three" {
		t.Errorf("received order = %v", texts)
	}
	hist, _ := bStore.Chat.History(alice, time.Time{}, 0)
	if len(hist) != 3 {
		t.Errorf("bob stored %d messages, want 3", len(hist))
	}
}

func TestUnackedMessagesAreResentAndDeduplicated(t *testing.T) {
	aliceRec, bobRec := newRecorder(), newRecorder()
	a, aStore := newService(t, aliceRec)
	b, bStore := newService(t, bobRec)
	msg, _ := a.Send(bob, "are you there?")

	// First link: the frame is read but the link dies before any ack.
	ctx, cancel := context.WithCancel(context.Background())
	out, in := pipeConns()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = a.Run(ctx, bob, func(context.Context) (Conn, error) { return out, nil })
	}()
	fr, err := in.ReadFrame()
	if err != nil || fr.Type != protocol.MsgChatText {
		t.Fatalf("first link frame = %+v, %v", fr, err)
	}
	aliceRec.wait(t, EventStatus, storage.StatusSent)
	var ct protocol.ChatText
	if err := protocol.Unmarshal(fr.Payload, &ct); err != nil {
		t.Fatal(err)
	}
	_ = in.Close()
	cancel()
	<-done

	// Second link: the message is sent again and acked.
	link(t, a, bob, b, alice)
	aliceRec.wait(t, EventStatus, storage.StatusDelivered)
	bobRec.wait(t, EventReceived, 0)
	if hist, _ := aStore.Chat.History(bob, time.Time{}, 0); hist[0].ID != msg.ID || hist[0].Status != storage.StatusDelivered {
		t.Errorf("alice history = %+v", hist)
	}

	// A further copy of the same ID is acked but neither stored nor reported.
	out2, in2 := pipeConns()
	serveDone := make(chan error, 1)
	go func() { serveDone <- b.Serve(context.Background(), alice, in2) }()
	if err := writeChat(out2, ct); err != nil {
		t.Fatal(err)
	}
	ack, err := out2.ReadFrame()
	if err != nil || ack.Type != protocol.MsgChatAck {
		t.Fatalf("duplicate not acked: %+v, %v", ack, err)
	}
	_ = out2.Close()
	<-serveDone
	if hist, _ := bStore.Chat.History(alice, time.Time{}, 0); len(hist) != 1 {
		t.Errorf("bob stored %d copies, want 1", len(hist))
	}
	select {
	case ev := <-bobRec.ch:
		t.Errorf("duplicate produced event %+v", ev)
	default:
	}
}

func writeChat(c Conn, m protocol.ChatText) error {
	payload, err := protocol.Marshal(&m)
	if err != nil {
		return err
	}
	return c.WriteFrame(protocol.Frame{Type: protocol.MsgChatText, Payload: payload})
}

func TestServeRejectsHostileInput(t *testing.T) {
	validID := protocol.ID{1}
	chatFrame := func(m protocol.ChatText) protocol.Frame {
		p, _ := protocol.Marshal(&m)
		return protocol.Frame{Type: protocol.MsgChatText, Payload: p}
	}
	tests := []struct {
		name  string
		frame protocol.Frame
	}{
		{"wrong type", protocol.Frame{Type: protocol.MsgClipSync, Payload: []byte{0xa0}}},
		{"garbage", protocol.Frame{Type: protocol.MsgChatText, Payload: []byte{0xff}}},
		{"invalid utf8", chatFrame(protocol.ChatText{ID: validID, SentAtUnixMs: 1, Text: "\xff"})},
		{"too long", chatFrame(protocol.ChatText{ID: validID, SentAtUnixMs: 1, Text: strings.Repeat("x", MaxTextBytes+1)})},
		{"empty", chatFrame(protocol.ChatText{ID: validID, SentAtUnixMs: 1})},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, bStore := newService(t, newRecorder())
			out, in := pipeConns()
			done := make(chan error, 1)
			go func() { done <- b.Serve(context.Background(), alice, in) }()

			go func() { _ = out.WriteFrame(tt.frame) }()

			select {
			case err := <-done:
				if !errors.Is(err, ErrProtocol) {
					t.Errorf("Serve() error = %v, want ErrProtocol", err)
				}
			case <-time.After(waitTimeout):
				t.Fatal("Serve kept a hostile stream open")
			}
			_ = out.Close()
			if hist, _ := bStore.Chat.History(alice, time.Time{}, 0); len(hist) != 0 {
				t.Errorf("stored hostile message: %+v", hist)
			}
		})
	}
}

func TestServeClampsTimestamps(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	rec := newRecorder()
	st := storage.OpenMemory()
	defer st.Close()
	b := New(Config{Store: st.Chat, Notify: rec.notify, Now: func() time.Time { return now }})
	out, in := pipeConns()
	done := make(chan error, 1)
	go func() { done <- b.Serve(context.Background(), alice, in) }()

	tests := []struct {
		name   string
		sentMs int64
		want   time.Time
	}{
		{"plausible past", now.Add(-time.Hour).UnixMilli(), now.Add(-time.Hour)},
		{"far future", now.Add(24 * time.Hour).UnixMilli(), now},
		{"zero", 0, now},
	}
	for i, tt := range tests {
		if err := writeChat(out, protocol.ChatText{ID: protocol.ID{byte(i + 1)}, SentAtUnixMs: tt.sentMs, Text: "x"}); err != nil {
			t.Fatal(err)
		}
		if _, err := out.ReadFrame(); err != nil {
			t.Fatal(err)
		}
		got := rec.wait(t, EventReceived, 0).Message.SentAt
		if !got.Equal(tt.want) {
			t.Errorf("%s: SentAt = %v, want %v", tt.name, got, tt.want)
		}
	}
	_ = out.Close()
	<-done
}

func TestSendValidation(t *testing.T) {
	a, _ := newService(t, newRecorder())
	tests := []struct {
		name string
		text string
	}{
		{"empty", ""},
		{"whitespace only", " \n\t "},
		{"invalid utf8", "\xff"},
		{"too long", strings.Repeat("x", MaxTextBytes+1)},
	}
	for _, tt := range tests {
		if _, err := a.Send(bob, tt.text); !errors.Is(err, ErrInvalidText) {
			t.Errorf("%s: Send() error = %v, want ErrInvalidText", tt.name, err)
		}
	}
}

func TestRunReturnsOpenError(t *testing.T) {
	a, _ := newService(t, newRecorder())
	boom := errors.New("no stream")

	err := a.Run(context.Background(), bob, func(context.Context) (Conn, error) { return nil, boom })

	if !errors.Is(err, boom) {
		t.Fatalf("Run() error = %v, want %v", err, boom)
	}
}

func TestAckForUnknownMessageIsIgnored(t *testing.T) {
	rec := newRecorder()
	a, _ := newService(t, rec)
	out, in := pipeConns()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, bob, func(context.Context) (Conn, error) { return out, nil }) }()

	payload, _ := protocol.Marshal(&protocol.ChatAck{ID: protocol.ID{9}})
	if err := in.WriteFrame(protocol.Frame{Type: protocol.MsgChatAck, Payload: payload}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	cancel()
	_ = in.Close()

	if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v", err)
	}
	select {
	case ev := <-rec.ch:
		t.Errorf("unexpected event %+v", ev)
	default:
	}
}

func TestSendRefusesWhenOutboxIsFull(t *testing.T) {
	a, _ := newService(t, newRecorder())
	for i := range MaxOutbox {
		if _, err := a.Send(bob, "queued"); err != nil {
			t.Fatalf("Send() #%d error = %v", i, err)
		}
	}

	_, err := a.Send(bob, "one too many")

	if !errors.Is(err, ErrOutboxFull) {
		t.Fatalf("Send() error = %v, want ErrOutboxFull", err)
	}
	if _, err := a.Send(alice, "other peer is fine"); err != nil {
		t.Fatalf("Send() to another peer error = %v", err)
	}
}

func TestRepeatedAndWrongDirectionAcksAreSilent(t *testing.T) {
	rec := newRecorder()
	a, aStore := newService(t, rec)
	msg, _ := a.Send(bob, "hi")
	incoming := storage.ChatMessage{
		ID: protocol.ID{0x42}, Peer: bob, Direction: storage.Incoming, Text: "theirs",
		SentAt: time.Now(), Status: storage.StatusDelivered,
	}
	if err := aStore.Chat.Append(incoming); err != nil {
		t.Fatal(err)
	}
	out, in := pipeConns()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, bob, func(context.Context) (Conn, error) { return out, nil }) }()
	if _, err := in.ReadFrame(); err != nil { // the message goes out
		t.Fatal(err)
	}
	rec.wait(t, EventStatus, storage.StatusSent)

	ack := func(id protocol.ID) {
		payload, _ := protocol.Marshal(&protocol.ChatAck{ID: id})
		if err := in.WriteFrame(protocol.Frame{Type: protocol.MsgChatAck, Payload: payload}); err != nil {
			t.Fatal(err)
		}
	}
	ack(msg.ID)
	rec.wait(t, EventStatus, storage.StatusDelivered)
	ack(msg.ID)      // repeated
	ack(incoming.ID) // an ack for the peer's own message
	time.Sleep(100 * time.Millisecond)
	cancel()
	_ = in.Close()
	<-done

	select {
	case ev := <-rec.ch:
		t.Errorf("unexpected event %+v", ev)
	default:
	}
	hist, _ := aStore.Chat.History(bob, time.Time{}, 0)
	for _, m := range hist {
		if m.Direction == storage.Incoming && m.Status != storage.StatusDelivered {
			t.Errorf("incoming message status changed to %v", m.Status)
		}
	}
}

// A coarse clock (Windows) gives quick messages the same time; the outbox
// must still keep them in the order they were sent.
func TestMessagesKeepOrderWhenTheClockDoesNotAdvance(t *testing.T) {
	st := storage.OpenMemory()
	t.Cleanup(func() { _ = st.Close() })
	frozen := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	svc := New(Config{Store: st.Chat, Now: func() time.Time { return frozen },
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})

	want := []string{"one", "two", "three", "four", "five", "six"}
	for _, text := range want {
		if _, err := svc.Send(bob, text); err != nil {
			t.Fatal(err)
		}
	}

	queued, err := st.Chat.Undelivered(bob)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range queued {
		got = append(got, m.Text)
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("outbox order = %v, want %v", got, want)
	}
}
