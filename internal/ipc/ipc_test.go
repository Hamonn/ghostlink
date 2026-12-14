package ipc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestMain(m *testing.M) {
	goleak.VerifyTestMain(m)
}

// shortDir keeps socket paths under the ~104-byte sun_path limit.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "glipc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

type echoParams struct {
	Text string `cbor:"1,keyasint"`
}

type stubHandler struct {
	events chan Event
}

func (h *stubHandler) Call(_ context.Context, method string, params Params) (any, error) {
	switch method {
	case "echo":
		var p echoParams
		if err := params.Decode(&p); err != nil {
			return nil, err
		}
		return echoParams{Text: p.Text + "!"}, nil
	case "locked":
		return nil, fmt.Errorf("doing work: %w", ErrLocked)
	case "boom":
		return nil, errors.New("secret internal detail")
	case "wrapped-internal":
		return nil, fmt.Errorf("%w: secret internal detail", ErrInternal)
	case "nothing":
		return nil, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrUnknownMethod, method)
}

func (h *stubHandler) Subscribe() (<-chan Event, func()) {
	return h.events, func() {}
}

func startServer(t *testing.T, h *stubHandler) string {
	t.Helper()
	sock := filepath.Join(shortDir(t), "run", "d.sock")
	ln, err := Listen(sock)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := NewServer(h, h, nil)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve() error = %v", err)
		}
	})
	return sock
}

func dial(t *testing.T, sock string) *Client {
	t.Helper()
	c, err := Dial(context.Background(), sock)
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestCallRoundTrip(t *testing.T) {
	c := dial(t, startServer(t, &stubHandler{}))

	var out echoParams
	err := c.Call(context.Background(), "echo", echoParams{Text: "hi"}, &out)

	if err != nil {
		t.Fatalf("Call() error = %v", err)
	}
	if out.Text != "hi!" {
		t.Errorf("result = %q, want %q", out.Text, "hi!")
	}
}

func TestCallWithoutParamsOrResult(t *testing.T) {
	c := dial(t, startServer(t, &stubHandler{}))

	if err := c.Call(context.Background(), "nothing", nil, nil); err != nil {
		t.Fatalf("Call() error = %v", err)
	}
}

func TestCallErrors(t *testing.T) {
	c := dial(t, startServer(t, &stubHandler{}))

	tests := []struct {
		method   string
		want     error
		hideText string
	}{
		{method: "locked", want: ErrLocked},
		{method: "nope", want: ErrUnknownMethod},
		{method: "boom", want: ErrInternal, hideText: "secret internal detail"},
		{method: "wrapped-internal", want: ErrInternal, hideText: "secret internal detail"},
	}
	for _, tt := range tests {
		t.Run(tt.method, func(t *testing.T) {
			err := c.Call(context.Background(), tt.method, nil, nil)

			if !errors.Is(err, tt.want) {
				t.Fatalf("Call() error = %v, want %v", err, tt.want)
			}
			if tt.hideText != "" && bytes.Contains([]byte(err.Error()), []byte(tt.hideText)) {
				t.Errorf("internal error text leaked to client: %v", err)
			}
		})
	}
	// The connection stays usable after errors.
	if err := c.Call(context.Background(), "nothing", nil, nil); err != nil {
		t.Fatalf("Call() after errors = %v", err)
	}
}

func TestSubscribeStreamsEvents(t *testing.T) {
	h := &stubHandler{events: make(chan Event, 2)}
	sock := startServer(t, h)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	events, err := Subscribe(ctx, sock)
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	h.events <- Event{Kind: EventPeerPending, Peer: "abc", SAS: &SASInfo{Digits: "123456"}}
	h.events <- Event{Kind: EventPeerAuthenticated, Peer: "abc"}

	for _, want := range []EventKind{EventPeerPending, EventPeerAuthenticated} {
		select {
		case ev := <-events:
			if ev.Kind != want || ev.Peer != "abc" {
				t.Fatalf("event = %+v, want kind %v", ev, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for %v", want)
		}
	}

	cancel()
	for range events { // channel must close after cancel
	}
}

func TestSubscribeEndsWhenServerSourceCloses(t *testing.T) {
	h := &stubHandler{events: make(chan Event)}
	sock := startServer(t, h)

	events, err := Subscribe(context.Background(), sock)
	if err != nil {
		t.Fatalf("Subscribe() error = %v", err)
	}
	close(h.events)

	select {
	case _, ok := <-events:
		if ok {
			t.Fatal("expected closed channel")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("subscription did not end")
	}
}

func TestReadMessageRejectsOversizedLength(t *testing.T) {
	var buf bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], MaxMessageSize+1)
	buf.Write(hdr[:])

	var v map[string]any
	err := readMessage(&buf, &v)

	if !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("readMessage() error = %v, want ErrMessageTooLarge", err)
	}
}

func TestReadMessageRejectsTruncatedBody(t *testing.T) {
	var buf bytes.Buffer
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 10)
	buf.Write(hdr[:])
	buf.WriteString("abc")

	var v map[string]any
	err := readMessage(&buf, &v)

	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("readMessage() error = %v, want ErrUnexpectedEOF", err)
	}
}

func TestServerDropsClientSendingGarbage(t *testing.T) {
	sock := startServer(t, &stubHandler{})
	conn, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte{0, 0, 0, 3, 0xff, 0xff, 0xff}); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("server kept a connection that sent invalid CBOR")
	}
}

func TestListenRefusesWhenAnotherServerIsLive(t *testing.T) {
	sock := startServer(t, &stubHandler{})

	_, err := Listen(sock)

	if !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("Listen() error = %v, want ErrAlreadyRunning", err)
	}
}

func TestListenReplacesStaleSocketAndRestrictsPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	sock := filepath.Join(shortDir(t), "run", "d.sock")
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sock, nil, 0o644); err != nil { // stale leftover
		t.Fatal(err)
	}

	ln, err := Listen(sock)
	if err != nil {
		t.Fatalf("Listen() error = %v", err)
	}
	defer ln.Close()

	fi, err := os.Stat(sock)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("socket mode = %v, want owner-only", fi.Mode().Perm())
	}
	di, err := os.Stat(filepath.Dir(sock))
	if err != nil {
		t.Fatal(err)
	}
	if di.Mode().Perm() != 0o700 {
		t.Errorf("socket dir mode = %v, want 0700", di.Mode().Perm())
	}
}

func TestDialReportsNotRunning(t *testing.T) {
	_, err := Dial(context.Background(), filepath.Join(shortDir(t), "none.sock"))

	if !errors.Is(err, ErrNotRunning) {
		t.Fatalf("Dial() error = %v, want ErrNotRunning", err)
	}
}

func TestCallHonoursContext(t *testing.T) {
	c := dial(t, startServer(t, &stubHandler{}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := c.Call(ctx, "nothing", nil, nil)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Call() error = %v, want context.Canceled", err)
	}
}

func TestParamsDecodeRejectsMissingAndInvalid(t *testing.T) {
	tests := []struct {
		name string
		p    Params
	}{
		{"missing", nil},
		{"garbage", Params{0xff, 0xff}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v echoParams
			if err := tt.p.Decode(&v); !errors.Is(err, ErrBadRequest) {
				t.Fatalf("Decode() error = %v, want ErrBadRequest", err)
			}
		})
	}
}

func TestErrorFormattingAndRemoteDetection(t *testing.T) {
	bare := &Error{Code: "x"}
	if bare.Error() != "ghostlink: x" {
		t.Errorf("Error() = %q", bare.Error())
	}
	if !IsRemote(fmt.Errorf("ctx: %w", ErrLocked)) {
		t.Error("IsRemote(wrapped *Error) = false")
	}
	if IsRemote(ErrNotRunning) {
		t.Error("IsRemote(local error) = true")
	}
	if errors.Is(ErrLocked, ErrNotFound) {
		t.Error("different codes must not match")
	}
}

func TestListenRejectsDirectoryAtSocketPath(t *testing.T) {
	sock := filepath.Join(shortDir(t), "d.sock")
	if err := os.Mkdir(sock, 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := Listen(sock); err == nil {
		t.Fatal("Listen() on a directory succeeded")
	}
}

func TestWriteMessageRejectsOversizedBody(t *testing.T) {
	big := echoParams{Text: string(make([]byte, MaxMessageSize+1))}

	err := writeMessage(io.Discard, big)

	if !errors.Is(err, ErrMessageTooLarge) {
		t.Fatalf("writeMessage() error = %v, want ErrMessageTooLarge", err)
	}
}

func TestListenRejectsOverlongPath(t *testing.T) {
	long := filepath.Join(shortDir(t), string(bytes.Repeat([]byte("x"), maxSocketPath)), "d.sock")

	_, err := Listen(long)

	if !errors.Is(err, ErrSocketPathTooLong) {
		t.Fatalf("Listen() error = %v, want ErrSocketPathTooLong", err)
	}
}

func TestSubscribeHonoursCancelledContext(t *testing.T) {
	sock := startServer(t, &stubHandler{events: make(chan Event)})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := Subscribe(ctx, sock); !errors.Is(err, context.Canceled) {
		t.Fatalf("Subscribe() error = %v, want context.Canceled", err)
	}
}
