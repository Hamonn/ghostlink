// Package protocol implements GhostLink's application wire format: a fixed
// 8-byte frame header, CBOR-encoded control messages, optional zstd payload
// compression and a FrameReadWriter over any io.ReadWriteCloser.
package protocol

import "fmt"

// MsgType identifies the kind of payload carried by a frame.
type MsgType uint8

// Message types defined by protocol version 1.
const (
	MsgHandshake    MsgType = 0x01
	MsgChatText     MsgType = 0x02
	MsgChatAck      MsgType = 0x03
	MsgClipSync     MsgType = 0x04
	MsgFileOffer    MsgType = 0x05
	MsgFileAccept   MsgType = 0x06
	MsgFileChunk    MsgType = 0x07
	MsgFileComplete MsgType = 0x08
	// MsgHello opens the control stream after the Noise handshake and states
	// whether the sender already trusts the peer.
	MsgHello MsgType = 0x09
	// MsgPairConfirm announces that the sender's user confirmed the SAS.
	MsgPairConfirm MsgType = 0x0A
	// MsgFileCancel declines or aborts a file transfer (either direction).
	MsgFileCancel MsgType = 0x0B
	// MsgEndpoints tells an authenticated peer where the sender can be
	// reached (LAN and public addresses), for reconnecting later.
	MsgEndpoints MsgType = 0x0C
)

var msgTypeNames = map[MsgType]string{
	MsgHandshake:    "Handshake",
	MsgChatText:     "ChatText",
	MsgChatAck:      "ChatAck",
	MsgClipSync:     "ClipSync",
	MsgFileOffer:    "FileOffer",
	MsgFileAccept:   "FileAccept",
	MsgFileChunk:    "FileChunk",
	MsgFileComplete: "FileComplete",
	MsgHello:        "Hello",
	MsgPairConfirm:  "PairConfirm",
	MsgFileCancel:   "FileCancel",
	MsgEndpoints:    "Endpoints",
}

// Valid reports whether t is a message type known to this protocol version.
func (t MsgType) Valid() bool {
	_, ok := msgTypeNames[t]
	return ok
}

func (t MsgType) String() string {
	if name, ok := msgTypeNames[t]; ok {
		return name
	}
	return fmt.Sprintf("MsgType(%#02x)", uint8(t))
}

// Flags is the 16-bit frame flag set.
type Flags uint16

const (
	// FlagZstd marks a payload compressed with zstd.
	FlagZstd Flags = 0x0001
	// FlagEOF marks the last chunk of a stream (e.g. a file transfer).
	FlagEOF Flags = 0x0002

	knownFlags = FlagZstd | FlagEOF
)

// Has reports whether every bit of other is set in f.
func (f Flags) Has(other Flags) bool { return f&other == other }
