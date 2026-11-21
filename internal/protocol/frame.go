package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// Version is the only wire protocol version this package speaks.
	Version uint8 = 0x01
	// HeaderSize is the fixed size of an encoded frame header in bytes.
	HeaderSize = 8
	// MaxPayloadSize is the hard per-frame payload limit (4 MiB). It applies
	// both to the bytes on the wire and to a payload after decompression.
	MaxPayloadSize = 4 * 1024 * 1024
)

var (
	ErrShortHeader   = errors.New("protocol: frame header shorter than 8 bytes")
	ErrBadVersion    = errors.New("protocol: unsupported frame version")
	ErrUnknownType   = errors.New("protocol: unknown message type")
	ErrUnknownFlags  = errors.New("protocol: unknown frame flags")
	ErrFrameTooLarge = errors.New("protocol: frame payload exceeds 4 MiB limit")
)

// Header is the fixed 8-byte frame prefix:
//
//	| Version u8 | MsgType u8 | Flags u16 BE | PayloadLength u32 BE |
type Header struct {
	Version uint8
	Type    MsgType
	Flags   Flags
	Length  uint32
}

// Frame is one decoded protocol unit. Payload is always the uncompressed body.
type Frame struct {
	Type    MsgType
	Flags   Flags
	Payload []byte
}

// Validate checks every header field against protocol limits. It must be
// called before any buffer is sized from Length.
func (h Header) Validate() error {
	switch {
	case h.Version != Version:
		return fmt.Errorf("%w: %#02x", ErrBadVersion, h.Version)
	case !h.Type.Valid():
		return fmt.Errorf("%w: %v", ErrUnknownType, h.Type)
	case h.Flags&^knownFlags != 0:
		return fmt.Errorf("%w: %#04x", ErrUnknownFlags, uint16(h.Flags&^knownFlags))
	case h.Length > MaxPayloadSize:
		return fmt.Errorf("%w: %d bytes", ErrFrameTooLarge, h.Length)
	}
	return nil
}

// Marshal encodes the header in network byte order. It does not validate.
func (h Header) Marshal() [HeaderSize]byte {
	var b [HeaderSize]byte
	b[0] = h.Version
	b[1] = byte(h.Type)
	binary.BigEndian.PutUint16(b[2:4], uint16(h.Flags))
	binary.BigEndian.PutUint32(b[4:8], h.Length)
	return b
}

// ParseHeader decodes and validates a header from the first 8 bytes of b.
func ParseHeader(b []byte) (Header, error) {
	if len(b) < HeaderSize {
		return Header{}, fmt.Errorf("%w: got %d", ErrShortHeader, len(b))
	}
	h := Header{
		Version: b[0],
		Type:    MsgType(b[1]),
		Flags:   Flags(binary.BigEndian.Uint16(b[2:4])),
		Length:  binary.BigEndian.Uint32(b[4:8]),
	}
	if err := h.Validate(); err != nil {
		return Header{}, err
	}
	return h, nil
}
