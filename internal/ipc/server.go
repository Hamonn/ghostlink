package ipc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"time"
)

const (
	// writeTimeout bounds a single message write to a client.
	writeTimeout = 10 * time.Second
	// maxConns bounds concurrent client connections (each may buffer up to
	// MaxMessageSize while reading).
	maxConns = 64
)

// Handler serves request/response methods.
type Handler interface {
	Call(ctx context.Context, method string, params Params) (any, error)
}

// EventSource feeds subscribers. Subscribe returns a channel that the source
// closes when it shuts down, and a cancel func that releases the subscription.
type EventSource interface {
	Subscribe() (<-chan Event, func())
}

// Server accepts IPC clients.
type Server struct {
	h   Handler
	src EventSource
	log *slog.Logger
}

// NewServer returns a server dispatching to h and streaming events from src.
func NewServer(h Handler, src EventSource, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	return &Server{h: h, src: src, log: log}
}

// Serve accepts connections until ctx is done (returns nil) or the listener
// fails. It closes ln and waits for every connection goroutine to stop.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	defer ln.Close()

	slots := make(chan struct{}, maxConns)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("ipc: accept: %w", err)
		}
		select {
		case slots <- struct{}{}:
		default:
			s.log.Warn("ipc connection limit reached; refusing client")
			_ = conn.Close()
			continue
		}
		wg.Go(func() {
			defer func() { <-slots }()
			s.serveConn(ctx, conn)
		})
	}
}

func (s *Server) serveConn(ctx context.Context, conn net.Conn) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	defer conn.Close()

	for {
		var req request
		if err := readMessage(conn, &req); err != nil {
			if !errors.Is(err, io.EOF) && ctx.Err() == nil {
				s.log.Debug("ipc client dropped", "err", err)
			}
			return
		}
		if req.Method == MethodSubscribe {
			s.stream(ctx, cancel, conn, req.ID)
			return
		}
		resp := s.dispatch(ctx, req)
		clear(req.Params) // may hold a passphrase; best-effort wipe
		if err := send(conn, resp); err != nil {
			return
		}
	}
}

func (s *Server) dispatch(ctx context.Context, req request) (resp response) {
	resp.ID = req.ID
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("ipc handler panic", "method", req.Method, "panic", r)
			resp = response{ID: req.ID, Error: ErrInternal}
		}
	}()
	result, err := s.h.Call(ctx, req.Method, Params(req.Params))
	if err != nil {
		resp.Error = s.toWireError(req.Method, err)
		return resp
	}
	raw, err := encode(result)
	if err != nil {
		resp.Error = s.toWireError(req.Method, err)
		return resp
	}
	resp.Result = raw
	return resp
}

// toWireError keeps the message of deliberate (*Error-wrapping) failures.
// Internal failures, wrapped in ErrInternal or not, are logged in full and
// reach the client only as the generic ErrInternal.
func (s *Server) toWireError(method string, err error) *Error {
	var e *Error
	if errors.As(err, &e) && e.Code != ErrInternal.Code {
		return &Error{Code: e.Code, Message: err.Error()}
	}
	s.log.Error("ipc method failed", "method", method, "err", err)
	return ErrInternal
}

// send writes one message with a deadline, so a client that stops reading
// cannot pin a server goroutine.
func send(conn net.Conn, v any) error {
	if err := conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}
	return writeMessage(conn, v)
}

// stream sends an acknowledgement and then events until the client goes
// away, the server stops or the source closes.
func (s *Server) stream(ctx context.Context, cancel context.CancelFunc, conn net.Conn, id uint64) {
	events, release := s.src.Subscribe()
	defer release()
	if err := send(conn, response{ID: id}); err != nil {
		return
	}
	// Subscribers send nothing more; reading detects their disconnect.
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	wg.Go(func() {
		_, _ = io.Copy(io.Discard, conn)
		cancel()
	})
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			if err := send(conn, response{Event: &ev}); err != nil {
				return
			}
		}
	}
}
