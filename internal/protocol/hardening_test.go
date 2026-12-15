package protocol

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestUnmarshalRejectsWrongLengthOrMissingIdentifiers(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		into any
	}{
		// {1: h'010203'} — a 3-byte ID must not be zero-padded to 16 bytes.
		{"short ChatAck ID", []byte{0xa1, 0x01, 0x43, 0x01, 0x02, 0x03}, &ChatAck{}},
		{"missing ChatAck ID", []byte{0xa0}, &ChatAck{}},
		{"missing FileChunk TransferID", []byte{0xa1, 0x02, 0x01}, &FileChunk{}},
		{"missing FileComplete hash", mustMarshal(t, map[int][]byte{1: bytes.Repeat([]byte{1}, 16)}), &FileComplete{}},
		{"missing FileCancel ID", mustMarshal(t, map[int]string{2: "x"}), &FileCancel{}},
		{"too many endpoints", mustMarshal(t, map[int][]string{1: make([]string, MaxEndpoints+1)}), &Endpoints{}},
		{"unparsable endpoint", mustMarshal(t, map[int][]string{1: {"not-an-address"}}), &Endpoints{}},
		{"overlong endpoint", mustMarshal(t, map[int][]string{1: {"1.2.3.4:5" + strings.Repeat(" ", 100)}}), &Endpoints{}},
		{"overlong FileCancel reason", mustMarshal(t, map[int]any{1: bytes.Repeat([]byte{1}, 16), 2: strings.Repeat("x", MaxCancelReason+1)}), &FileCancel{}},
		{"empty FileOffer name", mustMarshal(t, &FileOffer{TransferID: ID{1}, Hash: Hash{1}}), &FileOffer{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Unmarshal(tt.data, tt.into)

			if !errors.Is(err, ErrDecode) {
				t.Fatalf("Unmarshal() error = %v, want ErrDecode", err)
			}
		})
	}
}

func TestHandshakeConnRejectsLargeFrameBeforeReadingPayload(t *testing.T) {
	// Arrange: an unauthenticated peer announces a 1 MiB handshake message.
	hdr := Header{Version, MsgHandshake, 0, 1 << 20}.Marshal()
	conn := &countingConn{r: io.MultiReader(bytes.NewReader(hdr[:]), zeroReader{})}

	// Act
	_, err := NewHandshakeConn(NewFrameReadWriter(conn)).ReadMessage()

	// Assert
	if !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("ReadMessage() error = %v, want ErrFrameTooLarge", err)
	}
	if conn.bytesRead != HeaderSize {
		t.Fatalf("consumed %d bytes, want only the header", conn.bytesRead)
	}
}

func TestHandshakeConnRejectsCompressedOrMistypedFrameBeforeReadingPayload(t *testing.T) {
	tests := []struct {
		name    string
		hdr     Header
		wantErr error
	}{
		{"zstd handshake", Header{Version, MsgHandshake, FlagZstd, 32}, ErrUnexpectedFlags},
		{"chat during handshake", Header{Version, MsgChatText, 0, 32}, ErrUnexpectedType},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := tt.hdr.Marshal()
			conn := &countingConn{r: io.MultiReader(bytes.NewReader(raw[:]), zeroReader{})}

			_, err := NewHandshakeConn(NewFrameReadWriter(conn)).ReadMessage()

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ReadMessage() error = %v, want %v", err, tt.wantErr)
			}
			if conn.bytesRead != HeaderSize {
				t.Fatalf("consumed %d bytes, want only the header", conn.bytesRead)
			}
		})
	}
}

func TestZstdFallsBackToRawForIncompressiblePayload(t *testing.T) {
	// Arrange: random data near the limit would grow past 4 MiB if compressed.
	payload := make([]byte, MaxPayloadSize)
	if _, err := rand.Read(payload); err != nil {
		t.Fatal(err)
	}
	conn := &bufferConn{}
	frw := NewFrameReadWriter(conn)

	// Act
	err := frw.WriteFrame(Frame{Type: MsgFileChunk, Flags: FlagZstd | FlagEOF, Payload: payload})
	if err != nil {
		t.Fatalf("WriteFrame() error = %v", err)
	}
	got, err := frw.ReadFrame()

	// Assert
	if err != nil {
		t.Fatalf("ReadFrame() error = %v", err)
	}
	if got.Flags.Has(FlagZstd) || !got.Flags.Has(FlagEOF) {
		t.Fatalf("flags = %#x, want EOF without Zstd", uint16(got.Flags))
	}
	if !bytes.Equal(got.Payload, payload) {
		t.Fatal("payload mismatch after raw fallback")
	}
}
