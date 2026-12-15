package clipboard

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/png"
	"testing"
	"time"

	"github.com/hamonn/ghostlink/internal/protocol"
)

// smallPNG returns a real, decodable PNG.
func smallPNG(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewGray(image.Rect(0, 0, 4, 3))); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// pngHeader returns just a PNG signature and IHDR chunk claiming w×h: enough
// for png.DecodeConfig, which is all a bomb needs to be refused.
func pngHeader(w, h uint32) []byte {
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:], w)
	binary.BigEndian.PutUint32(ihdr[4:], h)
	ihdr[8], ihdr[9] = 8, 0 // 8-bit greyscale
	chunk := append([]byte("IHDR"), ihdr...)
	out := []byte("\x89PNG\r\n\x1a\n")
	out = binary.BigEndian.AppendUint32(out, uint32(len(ihdr)))
	out = append(out, chunk...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(chunk))
}

func TestPNGIsValidatedAndBoundedInSize(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		ok   bool
	}{
		{"real png", smallPNG(t), true},
		{"not a png", []byte("GIF89a not png"), false},
		{"signature only", []byte("\x89PNG\r\n\x1a\n"), false},
		{"too wide", pngHeader(maxImageSide+1, 10), false},
		{"too many pixels", pngHeader(10_000, 10_000), false},
	}
	for _, tt := range tests {
		err := Item{MIME: MIMEPNG, Data: tt.data}.Validate()
		if (err == nil) != tt.ok {
			t.Errorf("%s: Validate() = %v, want ok=%v", tt.name, err, tt.ok)
		}
	}
}

// swapRunner replaces the selection with a secret right after the content is
// read, as a password manager's auto-type might.
type swapRunner struct{ *fakeRunner }

func (s swapRunner) Output(ctx context.Context, limit int64, name string, args ...string) ([]byte, error) {
	out, err := s.fakeRunner.Output(ctx, limit, name, args...)
	if args[0] != "--list-types" {
		s.set("text/plain\nx-kde-passwordManagerHint\n", map[string]string{"text/plain": "secret"})
	}
	return out, err
}

func TestWaylandDropsSelectionThatChangedWhileReading(t *testing.T) {
	r := &fakeRunner{}
	r.set("text/plain\n", map[string]string{"text/plain": "harmless"})
	w := &Wayland{run: swapRunner{r}}

	if it, err := w.read(context.Background()); err == nil {
		t.Fatalf("read() = %+v; a selection that changed mid-read must be dropped", it)
	}
}

// deadRunner's `wl-paste --watch` exits at once, as on compositors without
// the data-control protocol.
type deadRunner struct{ *fakeRunner }

func (deadRunner) Lines(context.Context, string, ...string) (<-chan struct{}, error) {
	ch := make(chan struct{})
	close(ch)
	return ch, nil
}

func TestWaylandWatchReportsUnsupportedCompositor(t *testing.T) {
	w := &Wayland{run: deadRunner{&fakeRunner{}}}

	_, err := w.Watch(context.Background())

	if !errors.Is(err, ErrWatchUnsupported) {
		t.Fatalf("Watch() error = %v, want ErrWatchUnsupported", err)
	}
}

type failingWatch struct{ fakeClipboard }

func (*failingWatch) Name() string { return "broken" }
func (*failingWatch) Watch(context.Context) (<-chan Item, error) {
	return nil, ErrWatchUnsupported
}

func TestFallbackSwitchesBackendOnce(t *testing.T) {
	alt := newFakeClipboard()
	calls := 0
	fb := &fallback{primary: &failingWatch{}, alternative: func() (Backend, error) { calls++; return alt, nil }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	items, err := fb.Watch(ctx)
	if err != nil {
		t.Fatalf("Watch() error = %v", err)
	}
	if fb.Name() != "fake" {
		t.Errorf("Name() = %q after falling back", fb.Name())
	}
	if err := fb.Write(ctx, text("x")); err != nil || len(alt.writes()) != 1 {
		t.Fatalf("Write() went elsewhere: %v", err)
	}
	if _, err := fb.Watch(ctx); err != nil || calls != 1 {
		t.Fatalf("second Watch: err %v, alternative opened %d times", err, calls)
	}
	cancel()
	for range items {
	}
}

func TestFallbackWithoutAlternativeFails(t *testing.T) {
	fb := &fallback{primary: &failingWatch{}, alternative: func() (Backend, error) { return nil, ErrUnavailable }}

	if _, err := fb.Watch(context.Background()); !errors.Is(err, ErrWatchUnsupported) {
		t.Fatalf("Watch() error = %v", err)
	}
}

func TestAppliesAreSerialisedRateLimitedAndDeduplicated(t *testing.T) {
	b := newDevice(t, true)
	b.svc.minApply = 40 * time.Millisecond
	out, in := pipeConns()
	done := make(chan error, 1)
	go func() { done <- b.svc.Serve(context.Background(), alice, in) }()

	start := time.Now()
	for i, s := range []string{"one", "one", "two", "three"} {
		if err := out.WriteFrame(clipFrame(t, protocol.ClipSync{Seq: uint64(i + 1), MIME: MIMEText, Data: []byte(s)})); err != nil {
			t.Fatal(err)
		}
	}
	got := waitWrites(t, b.clip, 3)
	_ = out.Close()
	<-done

	if len(b.clip.writes()) != 3 || string(got[0].Data) != "one" || string(got[2].Data) != "three" {
		t.Fatalf("applied %+v; the repeated item must be written once", b.clip.writes())
	}
	if elapsed := time.Since(start); elapsed < 2*b.svc.minApply {
		t.Errorf("3 writes took %v; want at least %v between them", elapsed, b.svc.minApply)
	}
}

func TestServeReportsCorruptFrames(t *testing.T) {
	b := newDevice(t, true)
	out, in := pipeConns()
	done := make(chan error, 1)
	go func() { done <- b.svc.Serve(context.Background(), alice, in) }()

	go func() {
		_ = out.WriteFrame(protocol.Frame{Type: protocol.MsgClipSync, Payload: []byte("x")})
	}()

	select {
	case err := <-done:
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("Serve() error = %v, want ErrProtocol", err)
		}
	case <-time.After(waitTimeout):
		t.Fatal("corrupt stream kept open")
	}
	_ = out.Close()
}

// flakyClipboard fails its first write.
type flakyClipboard struct {
	*fakeClipboard
	failed bool
}

func (f *flakyClipboard) Write(ctx context.Context, it Item) error {
	if !f.failed {
		f.failed = true
		return errors.New("compositor said no")
	}
	return f.fakeClipboard.Write(ctx, it)
}

func TestFailedApplyDoesNotPoisonTheEchoFilter(t *testing.T) {
	clip := &flakyClipboard{fakeClipboard: newFakeClipboard()}
	s := New(Config{Backend: clip, Enabled: true})
	s.minApply = 0

	s.apply(context.Background(), alice, text("lost"))
	s.onLocal(text("lost")) // the user copies the same text themselves

	s.mu.Lock()
	version := s.version
	s.mu.Unlock()
	if version != 1 {
		t.Fatalf("local copy of content whose apply failed was ignored (version %d)", version)
	}
}
