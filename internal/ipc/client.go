package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/hamonn/ghostlink/internal/protocol"
)

const eventBuffer = 16

// Client issues sequential calls over one connection. It is safe for
// concurrent use; calls are serialised.
type Client struct {
	mu     sync.Mutex
	conn   net.Conn
	nextID uint64
	broken bool
}

// Dial connects to the daemon socket at path.
func Dial(ctx context.Context, path string) (*Client, error) {
	conn, err := dialSocket(ctx, path)
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn}, nil
}

func dialSocket(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %s: %w", ErrNotRunning, path, err)
	}
	return conn, nil
}

// Close closes the connection.
func (c *Client) Close() error { return c.conn.Close() }

// Call invokes method with params (nil for none) and decodes the result into
// result (nil to discard). Daemon failures are returned as *Error. If ctx
// ends mid-call the connection is closed, since the stream position is lost.
func (c *Client) Call(ctx context.Context, method string, params, result any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.broken {
		return fmt.Errorf("ipc: connection unusable after an earlier failure")
	}

	raw, err := encode(params)
	if err != nil {
		return err
	}
	defer clear(raw) // may hold a passphrase; best-effort wipe
	c.nextID++
	req := request{ID: c.nextID, Method: method, Params: raw}

	stop := context.AfterFunc(ctx, func() { _ = c.conn.SetDeadline(time.Unix(1, 0)) })
	resp, err := c.roundTrip(req)
	if !stop() || ctx.Err() != nil {
		c.broken = true
		_ = c.conn.Close()
		return ctx.Err()
	}
	if err != nil {
		c.broken = true
		return err
	}
	if resp.Error != nil {
		return resp.Error
	}
	if result != nil && len(resp.Result) > 0 {
		if err := protocol.Unmarshal(resp.Result, result); err != nil {
			return fmt.Errorf("%w: result: %w", errProtocol, err)
		}
	}
	return nil
}

func (c *Client) roundTrip(req request) (response, error) {
	if err := writeMessage(c.conn, req); err != nil {
		return response{}, err
	}
	var resp response
	if err := readMessage(c.conn, &resp); err != nil {
		return response{}, fmt.Errorf("ipc: read response: %w", err)
	}
	if resp.ID != req.ID {
		return response{}, fmt.Errorf("%w: response id %d for request %d", errProtocol, resp.ID, req.ID)
	}
	return resp, nil
}

// Subscribe opens a dedicated connection that streams daemon events. The
// channel closes when ctx ends or the daemon goes away.
func Subscribe(ctx context.Context, path string) (<-chan Event, error) {
	conn, err := dialSocket(ctx, path)
	if err != nil {
		return nil, err
	}
	// Registered before the handshake so cancellation also interrupts it.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	fail := func(err error) (<-chan Event, error) {
		stop()
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := writeMessage(conn, request{ID: 1, Method: MethodSubscribe}); err != nil {
		return fail(err)
	}
	var ack response
	if err := readMessage(conn, &ack); err != nil {
		return fail(fmt.Errorf("ipc: subscribe: %w", err))
	}
	if ack.Error != nil {
		return fail(ack.Error)
	}

	out := make(chan Event, eventBuffer)
	go func() {
		defer close(out)
		defer stop()
		defer conn.Close()
		for {
			var resp response
			if err := readMessage(conn, &resp); err != nil {
				return
			}
			if resp.Event == nil {
				continue
			}
			select {
			case out <- *resp.Event:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}

// IsRemote reports whether err came from the daemon (as opposed to a local
// connection failure).
func IsRemote(err error) bool {
	var e *Error
	return errors.As(err, &e)
}
