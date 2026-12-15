// Package clipboard syncs the clipboard between authenticated peers.
//
// A Backend watches and writes the local clipboard: a wl-paste/wl-copy
// wrapper on Wayland, golang.design/x/clipboard elsewhere. The Service
// sends local changes to every peer with a live session and applies what
// peers send, if clipboard sync is enabled on this device. Only plain text
// and PNG images are synced, within size limits; items a password manager
// marks as sensitive are never sent; contents are never logged.
package clipboard

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image/png"
	"os"
	"os/exec"
	"sync"
	"unicode/utf8"

	"golang.org/x/crypto/blake2b"
)

const (
	MIMEText = "text/plain"
	MIMEPNG  = "image/png"

	// Size limits keep a ClipSync frame well under the 4 MiB frame cap.
	MaxTextBytes  = 1 << 20
	MaxImageBytes = 3 << 20

	maxImageSide   = 16384
	maxImagePixels = 64_000_000
)

var (
	ErrUnavailable = errors.New("clipboard: no clipboard available")
	// ErrWatchUnsupported reports a backend that cannot watch this session's
	// clipboard (e.g. wl-paste --watch on a compositor without data-control).
	ErrWatchUnsupported = errors.New("clipboard: cannot watch the clipboard here")
	ErrEmpty            = errors.New("clipboard: nothing usable on the clipboard")
	ErrTooLarge         = errors.New("clipboard: content exceeds the size limit")
	ErrInvalidItem      = errors.New("clipboard: unsupported or invalid content")
)

// Item is one clipboard value.
type Item struct {
	MIME string // MIMEText or MIMEPNG
	Data []byte
	// Sensitive marks content a password manager asked not to share.
	Sensitive bool
}

// Validate accepts non-empty UTF-8 text and PNG images within the limits.
func (it Item) Validate() error {
	switch it.MIME {
	case MIMEText:
		if len(it.Data) == 0 || len(it.Data) > MaxTextBytes || !utf8.Valid(it.Data) {
			return fmt.Errorf("%w: text of %d bytes", ErrInvalidItem, len(it.Data))
		}
	case MIMEPNG:
		if len(it.Data) == 0 || len(it.Data) > MaxImageBytes {
			return fmt.Errorf("%w: image of %d bytes", ErrInvalidItem, len(it.Data))
		}
		// It must really be a PNG of sane dimensions: whatever lands on the
		// clipboard is parsed by other applications.
		cfg, err := png.DecodeConfig(bytes.NewReader(it.Data))
		if err != nil {
			return fmt.Errorf("%w: not a PNG image: %w", ErrInvalidItem, err)
		}
		if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxImageSide || cfg.Height > maxImageSide ||
			int64(cfg.Width)*int64(cfg.Height) > maxImagePixels {
			return fmt.Errorf("%w: image of %d×%d pixels", ErrInvalidItem, cfg.Width, cfg.Height)
		}
	default:
		return fmt.Errorf("%w: type %q", ErrInvalidItem, it.MIME)
	}
	return nil
}

func hashItem(it Item) [32]byte {
	h, _ := blake2b.New256(nil) // unkeyed construction cannot fail
	h.Write([]byte(it.MIME))
	h.Write([]byte{0})
	h.Write(it.Data)
	return [32]byte(h.Sum(nil))
}

// Backend reads and writes the local clipboard.
type Backend interface {
	Name() string
	// Watch reports clipboard changes until ctx ends, then closes the channel.
	Watch(ctx context.Context) (<-chan Item, error)
	Write(ctx context.Context, it Item) error
}

// Detect picks the clipboard backend for this session: the wl-clipboard
// tools on Wayland, golang.design/x/clipboard otherwise. It fails with
// ErrUnavailable when there is no clipboard (e.g. a headless server).
func Detect() (Backend, error) {
	return detect(os.Getenv, exec.LookPath, func() (Backend, error) { return NewNative() })
}

func detect(getenv func(string) string, lookPath func(string) (string, error), native func() (Backend, error)) (Backend, error) {
	if getenv("WAYLAND_DISPLAY") != "" {
		_, errPaste := lookPath("wl-paste")
		_, errCopy := lookPath("wl-copy")
		if errPaste == nil && errCopy == nil {
			return &fallback{primary: NewWayland(), alternative: native}, nil
		}
	}
	return native()
}

// fallback uses primary until it turns out unable to watch this session,
// then switches (once, for good) to the alternative.
type fallback struct {
	primary     Backend
	alternative func() (Backend, error)

	mu       sync.Mutex
	switched Backend
}

func (f *fallback) current() Backend {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.switched != nil {
		return f.switched
	}
	return f.primary
}

func (f *fallback) Name() string { return f.current().Name() }

func (f *fallback) Write(ctx context.Context, it Item) error { return f.current().Write(ctx, it) }

func (f *fallback) Watch(ctx context.Context) (<-chan Item, error) {
	b := f.current()
	items, err := b.Watch(ctx)
	if !errors.Is(err, ErrWatchUnsupported) || b != f.primary {
		return items, err
	}
	alt, altErr := f.alternative()
	if altErr != nil {
		return nil, errors.Join(err, altErr)
	}
	f.mu.Lock()
	f.switched = alt
	f.mu.Unlock()
	return alt.Watch(ctx)
}
