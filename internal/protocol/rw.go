package protocol

import (
	"errors"
	"fmt"
	"io"
	"sync"
)

// ErrUnexpectedType is returned when a frame of the wrong type arrives, e.g.
// application data before the handshake has completed.
var ErrUnexpectedType = errors.New("protocol: unexpected message type")

// ErrUnexpectedFlags is returned when a frame carries flags its type forbids.
var ErrUnexpectedFlags = errors.New("protocol: unexpected frame flags")

// MaxHandshakeMessageSize is the Noise protocol's per-message limit.
const MaxHandshakeMessageSize = 65535

// FrameReadWriter reads and writes frames over a byte stream.
//
// WriteFrame is safe for concurrent use; each frame is emitted with a single
// Write so frames never interleave. ReadFrame is serialised by its own lock,
// but frames on a stream are inherently ordered, so one reader is expected.
type FrameReadWriter struct {
	rwc io.ReadWriteCloser
	wmu sync.Mutex
	rmu sync.Mutex
}

// NewFrameReadWriter wraps rwc. The FrameReadWriter takes ownership of rwc.
func NewFrameReadWriter(rwc io.ReadWriteCloser) *FrameReadWriter {
	return &FrameReadWriter{rwc: rwc}
}

// WriteFrame validates, optionally compresses (FlagZstd) and sends f.
func (f *FrameReadWriter) WriteFrame(fr Frame) error {
	if len(fr.Payload) > MaxPayloadSize {
		return fmt.Errorf("write %v: %w: %d bytes", fr.Type, ErrFrameTooLarge, len(fr.Payload))
	}
	payload, flags := fr.Payload, fr.Flags
	if flags.Has(FlagZstd) {
		compressed, err := compress(payload)
		if err != nil {
			return fmt.Errorf("write %v: %w", fr.Type, err)
		}
		if len(compressed) < len(payload) {
			payload = compressed
		} else {
			// Incompressible data: send raw rather than grow (or overflow) the frame.
			flags &^= FlagZstd
		}
	}
	if len(payload) > MaxPayloadSize {
		return fmt.Errorf("write %v: %w: %d bytes on wire", fr.Type, ErrFrameTooLarge, len(payload))
	}
	h := Header{Version: Version, Type: fr.Type, Flags: flags, Length: uint32(len(payload))} // #nosec G115 -- bounded by MaxPayloadSize above
	if err := h.Validate(); err != nil {
		return fmt.Errorf("write %v: %w", fr.Type, err)
	}

	hdr := h.Marshal()
	buf := make([]byte, 0, HeaderSize+len(payload))
	buf = append(append(buf, hdr[:]...), payload...)

	f.wmu.Lock()
	defer f.wmu.Unlock()
	if _, err := f.rwc.Write(buf); err != nil {
		return fmt.Errorf("write %v frame: %w", fr.Type, err)
	}
	return nil
}

// ReadFrame reads the next frame. The header is fully validated (including the
// 4 MiB limit) before the payload buffer is allocated. A clean end of stream
// before any header byte is reported as io.EOF.
func (f *FrameReadWriter) ReadFrame() (Frame, error) {
	return f.readFrame(nil)
}

// readFrame reads one frame; accept, when non-nil, may reject a validated
// header before its payload is allocated or read.
func (f *FrameReadWriter) readFrame(accept func(Header) error) (Frame, error) {
	f.rmu.Lock()
	defer f.rmu.Unlock()

	var hdr [HeaderSize]byte
	if _, err := io.ReadFull(f.rwc, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return Frame{}, io.EOF
		}
		return Frame{}, fmt.Errorf("read frame header: %w", err)
	}
	h, err := ParseHeader(hdr[:])
	if err != nil {
		return Frame{}, fmt.Errorf("read frame header: %w", err)
	}
	if accept != nil {
		if err := accept(h); err != nil {
			return Frame{}, fmt.Errorf("read frame header: %w", err)
		}
	}

	payload := make([]byte, h.Length)
	if _, err := io.ReadFull(f.rwc, payload); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return Frame{}, fmt.Errorf("read %v payload: %w", h.Type, err)
	}
	if h.Flags.Has(FlagZstd) {
		if payload, err = decompress(payload); err != nil {
			return Frame{}, fmt.Errorf("read %v payload: %w", h.Type, err)
		}
	}
	return Frame{Type: h.Type, Flags: h.Flags, Payload: payload}, nil
}

// Close closes the underlying stream, unblocking pending reads and writes.
func (f *FrameReadWriter) Close() error {
	return f.rwc.Close()
}

// HandshakeConn carries opaque handshake messages as MsgHandshake frames. It
// satisfies crypto.MessageConn without either package importing the other.
type HandshakeConn struct {
	frw *FrameReadWriter
}

// NewHandshakeConn adapts frw for use during the Noise handshake.
func NewHandshakeConn(frw *FrameReadWriter) HandshakeConn {
	return HandshakeConn{frw: frw}
}

// WriteMessage sends msg as a single MsgHandshake frame.
func (c HandshakeConn) WriteMessage(msg []byte) error {
	return c.frw.WriteFrame(Frame{Type: MsgHandshake, Payload: msg})
}

// ReadMessage returns the next handshake message. Frames of any other type,
// with any flags, or larger than a Noise message are rejected from the header
// alone, so an unauthenticated peer cannot force large allocations.
func (c HandshakeConn) ReadMessage() ([]byte, error) {
	fr, err := c.frw.readFrame(acceptHandshakeHeader)
	if err != nil {
		return nil, err
	}
	return fr.Payload, nil
}

func acceptHandshakeHeader(h Header) error {
	switch {
	case h.Type != MsgHandshake:
		return fmt.Errorf("%w: got %v during handshake", ErrUnexpectedType, h.Type)
	case h.Flags != 0:
		return fmt.Errorf("%w: %#04x on handshake frame", ErrUnexpectedFlags, uint16(h.Flags))
	case h.Length > MaxHandshakeMessageSize:
		return fmt.Errorf("%w: handshake message of %d bytes", ErrFrameTooLarge, h.Length)
	}
	return nil
}

// Close closes the underlying transport.
func (c HandshakeConn) Close() error { return c.frw.Close() }
