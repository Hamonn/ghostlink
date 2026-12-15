package protocol

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/fxamacker/cbor/v2"
)

// ErrDecode wraps every CBOR decoding failure.
var ErrDecode = errors.New("protocol: invalid CBOR message")

// CBOR decoding limits for untrusted peer input.
const (
	cborMaxNestedLevels  = 16
	cborMaxArrayElements = 4096
	cborMaxMapPairs      = 256
)

var (
	encMode cbor.EncMode
	decMode cbor.DecMode
)

func init() {
	var err error
	// Options are static; failure here is a programming error.
	if encMode, err = cbor.CoreDetEncOptions().EncMode(); err != nil {
		panic(fmt.Sprintf("protocol: cbor enc mode: %v", err))
	}
	decMode, err = cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		MaxNestedLevels:  cborMaxNestedLevels,
		MaxArrayElements: cborMaxArrayElements,
		MaxMapPairs:      cborMaxMapPairs,
	}.DecMode()
	if err != nil {
		panic(fmt.Sprintf("protocol: cbor dec mode: %v", err))
	}
}

// Marshal encodes v as deterministic (Core Deterministic) CBOR.
func Marshal(v any) ([]byte, error) {
	b, err := encMode.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("protocol: encode %T: %w", v, err)
	}
	return b, nil
}

// validator is implemented by messages with required fields.
type validator interface{ Validate() error }

// Unmarshal strictly decodes CBOR data into v: duplicate keys, indefinite
// lengths, excessive nesting, trailing bytes, wrong-length identifiers and
// (for protocol messages) missing required fields are all rejected.
func Unmarshal(data []byte, v any) error {
	if err := decMode.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%w: %T: %w", ErrDecode, v, err)
	}
	if m, ok := v.(validator); ok {
		if err := m.Validate(); err != nil {
			return fmt.Errorf("%w: %T: %w", ErrDecode, v, err)
		}
	}
	return nil
}

// ID is a 128-bit random identifier for messages and transfers.
type ID [16]byte

// Hash is a BLAKE2b-256 content digest.
type Hash [32]byte

// UnmarshalCBOR requires a byte string of exactly 16 bytes (the default
// decoder would silently zero-pad a shorter one).
func (id *ID) UnmarshalCBOR(data []byte) error { return decodeFixed(data, id[:], "ID") }

// UnmarshalCBOR requires a byte string of exactly 32 bytes.
func (h *Hash) UnmarshalCBOR(data []byte) error { return decodeFixed(data, h[:], "hash") }

func decodeFixed(data, dst []byte, name string) error {
	var b []byte
	if err := decMode.Unmarshal(data, &b); err != nil {
		return err
	}
	if len(b) != len(dst) {
		return fmt.Errorf("%s is %d bytes, want %d", name, len(b), len(dst))
	}
	copy(dst, b)
	return nil
}

var (
	errMissingID   = errors.New("missing ID")
	errMissingHash = errors.New("missing hash")
	errMissingName = errors.New("missing file name")
)

func requireID(id ID) error {
	if id == (ID{}) {
		return errMissingID
	}
	return nil
}

func (m *ChatText) Validate() error   { return requireID(m.ID) }
func (m *ChatAck) Validate() error    { return requireID(m.ID) }
func (m *FileAccept) Validate() error { return requireID(m.TransferID) }
func (m *FileChunk) Validate() error  { return requireID(m.TransferID) }

func (m *FileOffer) Validate() error {
	switch {
	case m.TransferID == (ID{}):
		return errMissingID
	case m.Name == "":
		return errMissingName
	case m.Hash == (Hash{}):
		return errMissingHash
	}
	return nil
}

func (m *FileComplete) Validate() error {
	if m.TransferID == (ID{}) {
		return errMissingID
	}
	if m.Hash == (Hash{}) {
		return errMissingHash
	}
	return nil
}

// ChatText is a single chat message (MsgChatText).
type ChatText struct {
	ID           ID     `cbor:"1,keyasint"`
	SentAtUnixMs int64  `cbor:"2,keyasint"`
	Text         string `cbor:"3,keyasint"`
}

// ChatAck confirms delivery of a ChatText (MsgChatAck).
type ChatAck struct {
	ID ID `cbor:"1,keyasint"`
}

// ClipSync carries clipboard content (MsgClipSync).
type ClipSync struct {
	Seq  uint64 `cbor:"1,keyasint"`
	MIME string `cbor:"2,keyasint"`
	Data []byte `cbor:"3,keyasint"`
}

// FileOffer proposes a file or directory (tar.zst) transfer (MsgFileOffer).
// Name is untrusted and must be sanitised by the receiver before use.
type FileOffer struct {
	TransferID ID     `cbor:"1,keyasint"`
	Name       string `cbor:"2,keyasint"`
	Size       uint64 `cbor:"3,keyasint"`
	IsDir      bool   `cbor:"4,keyasint"`
	Hash       Hash   `cbor:"5,keyasint"` // BLAKE2b-256 of the content
}

// FileAccept accepts an offer, resuming at Offset (MsgFileAccept).
type FileAccept struct {
	TransferID ID     `cbor:"1,keyasint"`
	Offset     uint64 `cbor:"2,keyasint"`
}

// FileChunk carries a slice of file content (MsgFileChunk).
type FileChunk struct {
	TransferID ID     `cbor:"1,keyasint"`
	Offset     uint64 `cbor:"2,keyasint"`
	Data       []byte `cbor:"3,keyasint"`
}

// FileComplete finalises a transfer (MsgFileComplete).
type FileComplete struct {
	TransferID ID   `cbor:"1,keyasint"`
	Hash       Hash `cbor:"2,keyasint"`
}

// MaxCancelReason bounds FileCancel.Reason (bytes).
const MaxCancelReason = 256

// FileCancel declines an offer or aborts a running transfer
// (MsgFileCancel). Either side may send it.
type FileCancel struct {
	TransferID ID     `cbor:"1,keyasint"`
	Reason     string `cbor:"2,keyasint,omitempty"`
}

// Validate requires the transfer ID and bounds the reason.
func (m *FileCancel) Validate() error {
	if m.TransferID == (ID{}) {
		return errMissingID
	}
	if len(m.Reason) > MaxCancelReason {
		return fmt.Errorf("cancel reason exceeds %d bytes", MaxCancelReason)
	}
	return nil
}

// MaxEndpoints bounds the addresses in one Endpoints message, and
// maxEndpointLen each address string.
const (
	MaxEndpoints   = 16
	maxEndpointLen = 64
)

// Endpoints lists "host:port" addresses where the sender accepts
// connections (MsgEndpoints, control stream, authenticated sessions only).
type Endpoints struct {
	Addrs []string `cbor:"1,keyasint"`
}

// Validate bounds the list and requires parsable addresses.
func (m *Endpoints) Validate() error {
	if len(m.Addrs) > MaxEndpoints {
		return fmt.Errorf("%d endpoints exceed %d", len(m.Addrs), MaxEndpoints)
	}
	for _, a := range m.Addrs {
		if len(a) > maxEndpointLen {
			return fmt.Errorf("endpoint of %d bytes exceeds %d", len(a), maxEndpointLen)
		}
		if _, err := netip.ParseAddrPort(a); err != nil {
			return fmt.Errorf("endpoint %q: %w", a, err)
		}
	}
	return nil
}

// Hello is the first control-stream message after the Noise handshake
// (MsgHello). Trusted reports whether the sender already has the receiver in
// its trusted peers; it is a statement about the sender's policy only.
type Hello struct {
	Trusted bool `cbor:"1,keyasint"`
}

// PairConfirm tells the peer that the sender's user verified the SAS and the
// sender now trusts the peer (MsgPairConfirm).
type PairConfirm struct{}
