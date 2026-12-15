package clipboard

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRunner scripts wl-paste/wl-copy.
type fakeRunner struct {
	mu      sync.Mutex
	types   string
	content map[string]string
	copied  []string // "mime=data" for every wl-copy
	events  chan struct{}
}

func (f *fakeRunner) set(types string, content map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.types, f.content = types, content
}

func (f *fakeRunner) Output(_ context.Context, limit int64, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if name != "wl-paste" {
		return nil, errors.New("unexpected command " + name)
	}
	if args[0] == "--list-types" {
		if f.types == "" {
			return nil, errors.New("exit status 1: No selection")
		}
		return []byte(f.types), nil
	}
	data := f.content[args[len(args)-1]]
	if int64(len(data)) > limit {
		return nil, ErrTooLarge
	}
	return []byte(data), nil
}

func (f *fakeRunner) Input(_ context.Context, stdin []byte, name string, args ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.copied = append(f.copied, args[len(args)-1]+"="+string(stdin))
	return nil
}

func (f *fakeRunner) Lines(ctx context.Context, name string, args ...string) (<-chan struct{}, error) {
	out := make(chan struct{})
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case <-f.events:
				select {
				case out <- struct{}{}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

func TestWaylandReadPrefersPNGAndFlagsSecrets(t *testing.T) {
	tests := []struct {
		name      string
		types     string
		content   map[string]string
		want      Item
		wantEmpty bool
	}{
		{"plain text", "text/plain;charset=utf-8\nUTF8_STRING\n", map[string]string{"text/plain;charset=utf-8": "hi"}, text("hi"), false},
		{"image wins", "text/plain\nimage/png\n", map[string]string{"image/png": "PNG", "text/plain": "alt"}, Item{MIME: MIMEPNG, Data: []byte("PNG")}, false},
		// A secret is flagged without its content ever being read.
		{"password", "text/plain\nx-kde-passwordManagerHint\n", map[string]string{"text/plain": "s3cret"}, Item{MIME: MIMEText, Sensitive: true}, false},
		{"only html", "text/html\n", nil, Item{}, true},
		{"nothing", "", nil, Item{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &fakeRunner{}
			r.set(tt.types, tt.content)
			w := &Wayland{run: r}

			got, err := w.read(context.Background())

			if tt.wantEmpty {
				if !errors.Is(err, ErrEmpty) {
					t.Fatalf("read() = %+v, %v; want ErrEmpty", got, err)
				}
				return
			}
			if err != nil || got.MIME != tt.want.MIME || string(got.Data) != string(tt.want.Data) || got.Sensitive != tt.want.Sensitive {
				t.Fatalf("read() = %+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
}

func TestWaylandWriteUsesWlCopy(t *testing.T) {
	r := &fakeRunner{}
	w := &Wayland{run: r}

	if err := w.Write(context.Background(), Item{MIME: MIMEPNG, Data: []byte("img")}); err != nil {
		t.Fatal(err)
	}
	if len(r.copied) != 1 || r.copied[0] != "image/png=img" {
		t.Fatalf("wl-copy calls = %v", r.copied)
	}
}

func TestWaylandWatchReportsOnlyChanges(t *testing.T) {
	r := &fakeRunner{events: make(chan struct{})}
	r.set("text/plain\n", map[string]string{"text/plain": "already there"})
	w := &Wayland{run: r}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	items, err := w.Watch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r.events <- struct{}{} // wl-paste --watch fires for the current selection
	r.set("text/plain\n", map[string]string{"text/plain": "new copy"})
	r.events <- struct{}{}

	select {
	case it := <-items:
		if string(it.Data) != "new copy" {
			t.Fatalf("first reported item = %q; the existing selection must not be reported", it.Data)
		}
	case <-time.After(waitTimeout):
		t.Fatal("change not reported")
	}
	cancel()
	for range items {
	}
}

func TestExecRunner(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses sh")
	}
	r := execRunner{}
	ctx := context.Background()

	out, err := r.Output(ctx, 100, "sh", "-c", "printf hello")
	if err != nil || string(out) != "hello" {
		t.Fatalf("Output() = %q, %v", out, err)
	}
	if _, err := r.Output(ctx, 3, "sh", "-c", "printf hello"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("Output(limit 3) error = %v, want ErrTooLarge", err)
	}
	if err := r.Input(ctx, []byte("data"), "sh", "-c", "cat >/dev/null"); err != nil {
		t.Fatalf("Input() error = %v", err)
	}
	lctx, cancel := context.WithCancel(ctx)
	lines, err := r.Lines(lctx, "sh", "-c", "echo a; echo b; sleep 5")
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case <-lines:
		case <-time.After(waitTimeout):
			t.Fatal("line not reported")
		}
	}
	cancel()
	for range lines { // closes once the process is killed
	}
	if _, err := r.Output(ctx, 100, "sh", "-c", "exit 3"); err == nil || !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("Output(failing) error = %v", err)
	}
}

func TestDetectPicksBackend(t *testing.T) {
	noNative := func() (Backend, error) { return nil, ErrUnavailable }
	fakeNative := func() (Backend, error) { return newFakeClipboard(), nil }
	found := func(string) (string, error) { return "/usr/bin/x", nil }
	missing := func(string) (string, error) { return "", errors.New("not found") }
	env := func(wayland string) func(string) string {
		return func(k string) string {
			if k == "WAYLAND_DISPLAY" {
				return wayland
			}
			return ""
		}
	}
	tests := []struct {
		name     string
		getenv   func(string) string
		lookPath func(string) (string, error)
		native   func() (Backend, error)
		want     string
		wantErr  bool
	}{
		{"wayland with tools", env("wayland-1"), found, noNative, "wayland (wl-clipboard)", false},
		{"wayland without tools", env("wayland-1"), missing, fakeNative, "fake", false},
		{"x11 or other", env(""), found, fakeNative, "fake", false},
		{"headless", env(""), missing, noNative, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := detect(tt.getenv, tt.lookPath, tt.native)
			if tt.wantErr {
				if !errors.Is(err, ErrUnavailable) {
					t.Fatalf("detect() error = %v, want ErrUnavailable", err)
				}
				return
			}
			if err != nil || b.Name() != tt.want {
				t.Fatalf("detect() = %v, %v; want %s", b, err, tt.want)
			}
		})
	}
}
