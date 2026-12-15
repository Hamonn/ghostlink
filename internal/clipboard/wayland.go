package clipboard

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strings"
	"time"
)

const (
	// cmdTimeout bounds each wl-paste/wl-copy call, so an application that
	// owns the selection but never answers cannot stall syncing.
	cmdTimeout = 5 * time.Second
	// watchProbe is how long wl-paste --watch must survive to count as working.
	watchProbe    = time.Second
	maxTypesBytes = 64 << 10
	// passwordHint is the target KeePassXC and KDE add to secrets.
	passwordHint = "x-kde-passwordManagerHint"
)

// textTargets are the text types wl-paste may offer, most specific first.
var textTargets = []string{"text/plain;charset=utf-8", "text/plain", "UTF8_STRING", "STRING", "TEXT"}

// Runner runs the wl-clipboard tools (an interface so tests need no
// compositor).
type Runner interface {
	// Output runs a command and returns its stdout, failing with ErrTooLarge
	// beyond limit bytes.
	Output(ctx context.Context, limit int64, name string, args ...string) ([]byte, error)
	// Input runs a command with stdin.
	Input(ctx context.Context, stdin []byte, name string, args ...string) error
	// Lines runs a long-lived command and signals once per output line; the
	// channel closes when the command exits or ctx ends.
	Lines(ctx context.Context, name string, args ...string) (<-chan struct{}, error)
}

// Wayland uses wl-paste and wl-copy.
type Wayland struct{ run Runner }

// NewWayland returns the wl-clipboard backend.
func NewWayland() *Wayland { return &Wayland{run: execRunner{}} }

// Name identifies the backend.
func (w *Wayland) Name() string { return "wayland (wl-clipboard)" }

// Write sets the clipboard with wl-copy.
func (w *Wayland) Write(ctx context.Context, it Item) error {
	if err := w.run.Input(ctx, it.Data, "wl-copy", "--type", it.MIME); err != nil {
		return fmt.Errorf("clipboard: wl-copy: %w", err)
	}
	return nil
}

// Watch reports changes using `wl-paste --watch`, which only signals that the
// selection changed (its output goes to echo, whose output is just a line);
// the content is then fetched by read, which never reads sensitive items.
// The selection present when watching starts is not reported: only new
// copies are. If wl-paste --watch exits at once (no data-control on this
// compositor), Watch fails with ErrWatchUnsupported.
func (w *Wayland) Watch(ctx context.Context) (<-chan Item, error) {
	var last [32]byte
	if it, err := w.read(ctx); err == nil {
		last = hashItem(it)
	}
	ticks, err := w.run.Lines(ctx, "wl-paste", "--watch", "echo")
	if err != nil {
		return nil, fmt.Errorf("clipboard: wl-paste --watch: %w", err)
	}
	pending := false // the probe consumed a change signal
	select {
	case _, ok := <-ticks:
		if !ok {
			return nil, fmt.Errorf("%w: wl-paste --watch exited", ErrWatchUnsupported)
		}
		pending = true
	case <-time.After(watchProbe):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	out := make(chan Item)
	go func() {
		defer close(out)
		for pending || w.next(ticks) {
			pending = false
			it, err := w.read(ctx)
			if err != nil {
				continue // empty, unsupported or too large: nothing to sync
			}
			if h := hashItem(it); h != last {
				last = h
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

// next waits for the next change signal; false once the watcher ended.
func (w *Wayland) next(ticks <-chan struct{}) bool {
	_, ok := <-ticks
	return ok
}

// read fetches the current selection as PNG or text. Content marked
// sensitive is reported without being read.
func (w *Wayland) read(ctx context.Context) (Item, error) {
	raw, err := w.run.Output(ctx, maxTypesBytes, "wl-paste", "--list-types")
	if err != nil {
		return Item{}, ErrEmpty // wl-paste fails when nothing is selected
	}
	types := strings.Fields(string(raw))
	mime, target, limit := MIMEPNG, MIMEPNG, int64(MaxImageBytes)
	if !slices.Contains(types, MIMEPNG) {
		i := slices.IndexFunc(textTargets, func(t string) bool { return slices.Contains(types, t) })
		if i < 0 {
			return Item{}, ErrEmpty
		}
		mime, target, limit = MIMEText, textTargets[i], MaxTextBytes
	}
	if slices.Contains(types, passwordHint) {
		return Item{MIME: mime, Sensitive: true}, nil
	}
	data, err := w.run.Output(ctx, limit, "wl-paste", "--no-newline", "--type", target)
	if err != nil {
		return Item{}, err
	}
	// The selection may have changed between the two calls, possibly to a
	// secret: only trust content read while the offered types stayed the same.
	again, err := w.run.Output(ctx, maxTypesBytes, "wl-paste", "--list-types")
	if err != nil || !bytes.Equal(again, raw) {
		return Item{}, ErrEmpty
	}
	return Item{MIME: mime, Data: data}, nil
}

// execRunner runs real commands.
type execRunner struct{}

func (execRunner) Output(ctx context.Context, limit int64, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- callers pass the fixed wl-paste/wl-copy commands and arguments
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, limit+1))
	if int64(len(data)) > limit {
		cancel() // stop producing; the content is not wanted
		_ = cmd.Wait()
		return nil, ErrTooLarge
	}
	if err := errors.Join(readErr, cmd.Wait()); err != nil {
		return nil, fmt.Errorf("%s: %w: %s", name, err, strings.TrimSpace(stderr.String()))
	}
	return data, nil
}

func (execRunner) Input(ctx context.Context, stdin []byte, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- callers pass the fixed wl-paste/wl-copy commands and arguments
	cmd.Stdin = bytes.NewReader(stdin)
	// No stdout/stderr pipes: wl-copy forks a child that keeps serving the
	// selection and would hold pipes (and Wait) open.
	return cmd.Run()
}

func (execRunner) Lines(ctx context.Context, name string, args ...string) (<-chan struct{}, error) {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- callers pass the fixed wl-paste/wl-copy commands and arguments
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	out := make(chan struct{})
	go func() {
		defer close(out)
		defer func() { _ = cmd.Wait() }() // reaps the process, killed when ctx ends
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			select {
			case out <- struct{}{}:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}
