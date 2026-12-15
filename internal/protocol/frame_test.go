package protocol

import (
	"bytes"
	"errors"
	"testing"
)

func TestHeaderMarshalUsesBigEndianLayout(t *testing.T) {
	// Arrange
	h := Header{Version: Version, Type: MsgChatText, Flags: FlagZstd | FlagEOF, Length: 0x01020304}
	want := []byte{0x01, 0x02, 0x00, 0x03, 0x01, 0x02, 0x03, 0x04}

	// Act
	got := h.Marshal()

	// Assert
	if !bytes.Equal(got[:], want) {
		t.Fatalf("Marshal() = % x, want % x", got, want)
	}
}

func TestParseHeaderRoundTrip(t *testing.T) {
	tests := []struct {
		name string
		h    Header
	}{
		{"handshake empty", Header{Version, MsgHandshake, 0, 0}},
		{"chunk eof", Header{Version, MsgFileChunk, FlagEOF, 1024}},
		{"clip zstd", Header{Version, MsgClipSync, FlagZstd, 77}},
		{"max payload", Header{Version, MsgFileComplete, 0, MaxPayloadSize}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := tt.h.Marshal()

			got, err := ParseHeader(raw[:])

			if err != nil {
				t.Fatalf("ParseHeader() error = %v", err)
			}
			if got != tt.h {
				t.Fatalf("ParseHeader() = %+v, want %+v", got, tt.h)
			}
		})
	}
}

func TestParseHeaderRejectsInvalidHeaders(t *testing.T) {
	tests := []struct {
		name    string
		raw     []byte
		wantErr error
	}{
		{"short buffer", []byte{0x01, 0x02, 0x00}, ErrShortHeader},
		{"bad version", []byte{0x02, 0x02, 0, 0, 0, 0, 0, 0}, ErrBadVersion},
		{"zero type", []byte{0x01, 0x00, 0, 0, 0, 0, 0, 0}, ErrUnknownType},
		{"type above range", []byte{0x01, 0x0D, 0, 0, 0, 0, 0, 0}, ErrUnknownType},
		{"unknown flag bit", []byte{0x01, 0x02, 0x00, 0x04, 0, 0, 0, 0}, ErrUnknownFlags},
		{"one byte over limit", []byte{0x01, 0x02, 0, 0, 0x00, 0x40, 0x00, 0x01}, ErrFrameTooLarge},
		{"max uint32 length", []byte{0x01, 0x02, 0, 0, 0xff, 0xff, 0xff, 0xff}, ErrFrameTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseHeader(tt.raw)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ParseHeader() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestMsgTypeString(t *testing.T) {
	tests := []struct {
		t    MsgType
		want string
	}{
		{MsgHandshake, "Handshake"},
		{MsgChatText, "ChatText"},
		{MsgChatAck, "ChatAck"},
		{MsgClipSync, "ClipSync"},
		{MsgFileOffer, "FileOffer"},
		{MsgFileAccept, "FileAccept"},
		{MsgFileChunk, "FileChunk"},
		{MsgFileComplete, "FileComplete"},
		{MsgHello, "Hello"},
		{MsgPairConfirm, "PairConfirm"},
		{MsgFileCancel, "FileCancel"},
		{MsgEndpoints, "Endpoints"},
		{MsgType(0x42), "MsgType(0x42)"},
	}
	for _, tt := range tests {
		if got := tt.t.String(); got != tt.want {
			t.Errorf("MsgType(%#x).String() = %q, want %q", uint8(tt.t), got, tt.want)
		}
	}
}

func TestFlagsHas(t *testing.T) {
	f := FlagZstd | FlagEOF

	if !f.Has(FlagZstd) || !f.Has(FlagEOF) {
		t.Fatalf("Flags(%#x).Has() missing a set bit", uint16(f))
	}
	if Flags(0).Has(FlagEOF) {
		t.Fatal("empty Flags reports FlagEOF set")
	}
}
