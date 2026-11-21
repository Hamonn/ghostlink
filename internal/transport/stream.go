package transport

import (
	"fmt"

	"github.com/hamonn/ghostlink/internal/protocol"
	"github.com/quic-go/quic-go"
)

// StreamKind is announced in the first byte of every application stream.
type StreamKind uint8

const (
	StreamChat StreamKind = iota + 1
	StreamClipboard
	StreamFile
)

func (k StreamKind) valid() bool { return k >= StreamChat && k <= StreamFile }

func (k StreamKind) String() string {
	switch k {
	case StreamChat:
		return "chat"
	case StreamClipboard:
		return "clipboard"
	case StreamFile:
		return "file"
	}
	return fmt.Sprintf("StreamKind(%d)", uint8(k))
}

// Stream is an authenticated application stream carrying protocol frames.
// Close cancels reading and closes the write side.
type Stream struct {
	*protocol.FrameReadWriter
	Kind StreamKind
}

func newStream(kind StreamKind, raw *quic.Stream) *Stream {
	return &Stream{FrameReadWriter: protocol.NewFrameReadWriter(streamRWC{raw}), Kind: kind}
}

func rejectStream(st *quic.Stream, code quic.StreamErrorCode) {
	st.CancelRead(code)
	st.CancelWrite(code)
}
