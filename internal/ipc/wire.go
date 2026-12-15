package ipc

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/fxamacker/cbor/v2"
	"github.com/hamonn/ghostlink/internal/protocol"
)

// MaxMessageSize matches the peer protocol's frame limit (CLAUDE.md #4).
const MaxMessageSize = protocol.MaxPayloadSize

const lengthPrefixSize = 4

type request struct {
	ID     uint64          `cbor:"1,keyasint"`
	Method string          `cbor:"2,keyasint"`
	Params cbor.RawMessage `cbor:"3,keyasint,omitempty"`
}

type response struct {
	ID     uint64          `cbor:"1,keyasint"`
	Result cbor.RawMessage `cbor:"2,keyasint,omitempty"`
	Error  *Error          `cbor:"3,keyasint,omitempty"`
	Event  *Event          `cbor:"4,keyasint,omitempty"`
}

// Params is a request's raw CBOR parameters.
type Params []byte

// Decode strictly decodes the parameters into v.
func (p Params) Decode(v any) error {
	if len(p) == 0 {
		return fmt.Errorf("%w: missing parameters", ErrBadRequest)
	}
	if err := protocol.Unmarshal(p, v); err != nil {
		return fmt.Errorf("%w: %w", ErrBadRequest, err)
	}
	return nil
}

func encode(v any) (cbor.RawMessage, error) {
	if v == nil {
		return nil, nil
	}
	return protocol.Marshal(v)
}

// writeMessage writes one length-prefixed CBOR message in a single Write.
func writeMessage(w io.Writer, v any) error {
	body, err := protocol.Marshal(v)
	if err != nil {
		return err
	}
	if len(body) > MaxMessageSize {
		return fmt.Errorf("%w: %d bytes", ErrMessageTooLarge, len(body))
	}
	buf := make([]byte, lengthPrefixSize, lengthPrefixSize+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body))) // #nosec G115 -- len(body) <= MaxMessageSize, checked above
	buf = append(buf, body...)
	clear(body)
	_, err = w.Write(buf)
	clear(buf) // messages may carry a passphrase; best-effort wipe
	if err != nil {
		return fmt.Errorf("ipc: write: %w", err)
	}
	return nil
}

// readMessage reads one message. The length is checked before allocating, so
// a hostile length cannot exhaust memory. A clean close returns io.EOF.
func readMessage(r io.Reader, v any) error {
	var hdr [lengthPrefixSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxMessageSize {
		return fmt.Errorf("%w: %d bytes", ErrMessageTooLarge, n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return fmt.Errorf("ipc: read body: %w", err)
	}
	// Decoding copies byte strings, so body can be wiped right after.
	defer clear(body)
	if err := protocol.Unmarshal(body, v); err != nil {
		return fmt.Errorf("%w: %w", errProtocol, err)
	}
	return nil
}
