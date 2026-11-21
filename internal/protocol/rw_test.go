package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// bufferConn is an in-memory io.ReadWriteCloser for byte-level assertions.
type bufferConn struct {
	bytes.Buffer
	closed bool
}

func (b *bufferConn) Close() error { b.closed = true; return nil }

// countingConn serves a fixed prefix and records every byte requested from it,
// so tests can prove the payload was never read (and therefore never allocated).
type countingConn struct {
	r         io.Reader
	bytesRead int
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.bytesRead += n
	return n, err
}
func (c *countingConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *countingConn) Close() error                { return nil }

func pipePair(t *testing.T) (*FrameReadWriter, *FrameReadWriter) {
	t.Helper()
	a, b := net.Pipe()
	fa, fb := NewFrameReadWriter(a), NewFrameReadWriter(b)
	t.Cleanup(func() {
		_ = fa.Close()
		_ = fb.Close()
	})
	return fa, fb
}

func TestFrameRoundTripOverPipe(t *testing.T) {
	tests := []struct {
		name  string
		frame Frame
	}{
		{"empty payload", Frame{Type: MsgChatAck}},
		{"chat text", Frame{Type: MsgChatText, Payload: []byte("hello")}},
		{"last chunk", Frame{Type: MsgFileChunk, Flags: FlagEOF, Payload: bytes.Repeat([]byte{0xAB}, 70_000)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Arrange
			writer, reader := pipePair(t)
			errc := make(chan error, 1)

			// Act
			go func() { errc <- writer.WriteFrame(tt.frame) }()
			got, err := reader.ReadFrame()

			// Assert
			if err != nil {
				t.Fatalf("ReadFrame() error = %v", err)
			}
			if werr := <-errc; werr != nil {
				t.Fatalf("WriteFrame() error = %v", werr)
			}
			if got.Type != tt.frame.Type || got.Flags != tt.frame.Flags || !bytes.Equal(got.Payload, tt.frame.Payload) {
				t.Fatalf("ReadFrame() = {%v %#x len=%d}, want {%v %#x len=%d}",
					got.Type, got.Flags, len(got.Payload), tt.frame.Type, tt.frame.Flags, len(tt.frame.Payload))
			}
		})
	}
}

func TestReadFrameRejectsOversizedBeforeReadingPayload(t *testing.T) {
	// Arrange: a header announcing 4 GiB followed by an endless stream.
	hdr := []byte{Version, byte(MsgFileChunk), 0, 0, 0xff, 0xff, 0xff, 0xff}
	conn := &countingConn{r: io.MultiReader(bytes.NewReader(hdr), zeroReader{})}
	frw := NewFrameReadWriter(conn)

	// Act
	_, err := frw.ReadFrame()

	// Assert
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("ReadFrame() error = %v, want ErrFrameTooLarge", err)
	}
	if conn.bytesRead != HeaderSize {
		t.Fatalf("ReadFrame() consumed %d bytes, want only the %d-byte header", conn.bytesRead, HeaderSize)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestWriteFrameRejectsOversizedPayload(t *testing.T) {
	// Arrange
	conn := &bufferConn{}
	frw := NewFrameReadWriter(conn)

	// Act
	err := frw.WriteFrame(Frame{Type: MsgFileChunk, Payload: make([]byte, MaxPayloadSize+1)})

	// Assert
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("WriteFrame() error = %v, want ErrFrameTooLarge", err)
	}
	if conn.Len() != 0 {
		t.Fatalf("WriteFrame() wrote %d bytes on rejection", conn.Len())
	}
}

func TestWriteFrameRejectsInvalidTypeAndFlags(t *testing.T) {
	tests := []struct {
		name    string
		frame   Frame
		wantErr error
	}{
		{"unknown type", Frame{Type: MsgType(0x7f)}, ErrUnknownType},
		{"unknown flag", Frame{Type: MsgChatText, Flags: 0x8000}, ErrUnknownFlags},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := NewFrameReadWriter(&bufferConn{}).WriteFrame(tt.frame)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("WriteFrame() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestReadFrameReportsCleanEOF(t *testing.T) {
	_, err := NewFrameReadWriter(&bufferConn{}).ReadFrame()

	if !errors.Is(err, io.EOF) {
		t.Fatalf("ReadFrame() error = %v, want io.EOF", err)
	}
}

func TestReadFrameReportsTruncatedPayload(t *testing.T) {
	// Arrange: header promises 10 bytes, stream carries 3.
	conn := &bufferConn{}
	h := Header{Version, MsgChatText, 0, 10}.Marshal()
	conn.Write(h[:])
	conn.Write([]byte("abc"))

	// Act
	_, err := NewFrameReadWriter(conn).ReadFrame()

	// Assert
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("ReadFrame() error = %v, want io.ErrUnexpectedEOF", err)
	}
}

func TestZstdFrameRoundTripShrinksWirePayload(t *testing.T) {
	// Arrange
	conn := &bufferConn{}
	frw := NewFrameReadWriter(conn)
	payload := bytes.Repeat([]byte("ghostlink clipboard "), 50_000) // ~1 MB, highly compressible

	// Act
	if err := frw.WriteFrame(Frame{Type: MsgClipSync, Flags: FlagZstd, Payload: payload}); err != nil {
		t.Fatalf("WriteFrame() error = %v", err)
	}
	wireLen := conn.Len()
	got, err := frw.ReadFrame()

	// Assert
	if err != nil {
		t.Fatalf("ReadFrame() error = %v", err)
	}
	if wireLen >= len(payload)/10 {
		t.Fatalf("compressed frame is %d bytes, expected far below %d", wireLen, len(payload))
	}
	if !got.Flags.Has(FlagZstd) || !bytes.Equal(got.Payload, payload) {
		t.Fatal("ReadFrame() did not return the original decompressed payload")
	}
}

func TestReadFrameRejectsDecompressionBomb(t *testing.T) {
	// Arrange: a tiny compressed frame that inflates past the 4 MiB limit.
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	bomb := enc.EncodeAll(make([]byte, MaxPayloadSize+1), nil)
	_ = enc.Close()

	conn := &bufferConn{}
	h := Header{Version, MsgClipSync, FlagZstd, uint32(len(bomb))}.Marshal()
	conn.Write(h[:])
	conn.Write(bomb)

	// Act
	_, err = NewFrameReadWriter(conn).ReadFrame()

	// Assert
	if !errors.Is(err, ErrDecompressedTooLarge) {
		t.Fatalf("ReadFrame() error = %v, want ErrDecompressedTooLarge", err)
	}
}

func TestReadFrameRejectsCorruptZstd(t *testing.T) {
	conn := &bufferConn{}
	h := Header{Version, MsgClipSync, FlagZstd, 4}.Marshal()
	conn.Write(h[:])
	conn.Write([]byte{0xde, 0xad, 0xbe, 0xef})

	_, err := NewFrameReadWriter(conn).ReadFrame()

	if !errors.Is(err, ErrDecompress) {
		t.Fatalf("ReadFrame() error = %v, want ErrDecompress", err)
	}
}

func TestConcurrentWriteFrameKeepsFramesIntact(t *testing.T) {
	// Arrange
	const writers, perWriter = 8, 50
	conn := &lockedConn{}
	frw := NewFrameReadWriter(conn)
	var wg sync.WaitGroup

	// Act
	for w := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range perWriter {
				p := fmt.Appendf(nil, "writer=%d seq=%d", w, i)
				if err := frw.WriteFrame(Frame{Type: MsgChatText, Payload: p}); err != nil {
					t.Errorf("WriteFrame() error = %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()

	// Assert
	seen := make(map[string]bool)
	for range writers * perWriter {
		fr, err := frw.ReadFrame()
		if err != nil {
			t.Fatalf("ReadFrame() error = %v", err)
		}
		seen[string(fr.Payload)] = true
	}
	if len(seen) != writers*perWriter {
		t.Fatalf("got %d distinct frames, want %d", len(seen), writers*perWriter)
	}
}

// lockedConn makes bufferConn safe for the concurrent-writer test; the
// FrameReadWriter's own lock is what keeps frames from interleaving.
type lockedConn struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedConn) Read(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Read(p)
}
func (l *lockedConn) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}
func (l *lockedConn) Close() error { return nil }

func TestHandshakeConnCarriesHandshakeFrames(t *testing.T) {
	// Arrange
	a, b := pipePair(t)
	ca, cb := NewHandshakeConn(a), NewHandshakeConn(b)
	msg := []byte("noise message 1")
	errc := make(chan error, 1)

	// Act
	go func() { errc <- ca.WriteMessage(msg) }()
	got, err := cb.ReadMessage()

	// Assert
	if err != nil {
		t.Fatalf("ReadMessage() error = %v", err)
	}
	if werr := <-errc; werr != nil {
		t.Fatalf("WriteMessage() error = %v", werr)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("ReadMessage() = %q, want %q", got, msg)
	}
}

func TestHandshakeConnRejectsNonHandshakeFrame(t *testing.T) {
	// Arrange: a peer sends application data before the handshake finished.
	conn := &bufferConn{}
	h := Header{Version, MsgChatText, 0, 2}.Marshal()
	conn.Write(h[:])
	conn.Write([]byte("hi"))

	// Act
	_, err := NewHandshakeConn(NewFrameReadWriter(conn)).ReadMessage()

	// Assert
	if !errors.Is(err, ErrUnexpectedType) {
		t.Fatalf("ReadMessage() error = %v, want ErrUnexpectedType", err)
	}
}

func TestHandshakeConnCloseClosesTransport(t *testing.T) {
	conn := &bufferConn{}

	if err := NewHandshakeConn(NewFrameReadWriter(conn)).Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if !conn.closed {
		t.Fatal("Close() did not close the underlying transport")
	}
}

func TestHeaderLengthFieldMatchesPayload(t *testing.T) {
	conn := &bufferConn{}
	payload := []byte("12345")

	if err := NewFrameReadWriter(conn).WriteFrame(Frame{Type: MsgChatText, Payload: payload}); err != nil {
		t.Fatal(err)
	}

	raw := conn.Bytes()
	if got := binary.BigEndian.Uint32(raw[4:8]); got != uint32(len(payload)) {
		t.Fatalf("PayloadLength = %d, want %d", got, len(payload))
	}
	if len(raw) != HeaderSize+len(payload) {
		t.Fatalf("wire size = %d, want %d", len(raw), HeaderSize+len(payload))
	}
}
