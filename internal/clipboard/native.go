package clipboard

import (
	"context"
	"fmt"

	xclip "golang.design/x/clipboard"
)

// Native uses golang.design/x/clipboard (X11, macOS, Windows, and Wayland
// compositors with data-control). On Linux and macOS it needs a cgo build.
type Native struct{}

// NewNative initialises the platform clipboard.
func NewNative() (*Native, error) {
	if err := xclip.Init(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return &Native{}, nil
}

// Name identifies the backend.
func (*Native) Name() string { return "native" }

// Write sets the clipboard.
func (*Native) Write(ctx context.Context, it Item) error {
	format := xclip.FmtText
	if it.MIME == MIMEPNG {
		format = xclip.FmtImage
	}
	if _, err := xclip.Write(ctx, format, it.Data); err != nil {
		return fmt.Errorf("clipboard: write: %w", err)
	}
	return nil
}

// Watch reports text and image changes until ctx ends.
func (*Native) Watch(ctx context.Context) (<-chan Item, error) {
	src := xclip.Watch(ctx, xclip.FmtText, xclip.FmtImage)
	out := make(chan Item)
	go func() {
		defer close(out)
		for d := range src {
			// The library checks sensitivity separately from reading; ask
			// again so a secret copied in between is not taken as harmless.
			sensitive := d.Sensitive
			if !sensitive {
				if secret, err := xclip.Sensitive(ctx); err == nil && secret {
					sensitive = true
				}
			}
			it := Item{Data: d.Bytes, Sensitive: sensitive}
			switch d.Format {
			case xclip.FmtText:
				it.MIME = MIMEText
			case xclip.FmtImage:
				it.MIME = MIMEPNG
			default:
				continue
			}
			select {
			case out <- it:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}
