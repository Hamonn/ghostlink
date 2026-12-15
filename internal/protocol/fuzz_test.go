package protocol

import (
	"bytes"
	"io"
	"reflect"
	"testing"
)

// bufRWC is an in-memory io.ReadWriteCloser.
type bufRWC struct{ *bytes.Buffer }

func (bufRWC) Close() error { return nil }

func FuzzReadFrame(f *testing.F) {
	for _, fr := range []Frame{
		{Type: MsgChatText, Payload: []byte("hello")},
		{Type: MsgClipSync, Flags: FlagZstd, Payload: bytes.Repeat([]byte("ab"), 512)},
		{Type: MsgPairConfirm},
	} {
		var buf bytes.Buffer
		if err := NewFrameReadWriter(bufRWC{&buf}).WriteFrame(fr); err != nil {
			f.Fatal(err)
		}
		f.Add(buf.Bytes())
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		r := NewFrameReadWriter(bufRWC{bytes.NewBuffer(data)})
		for {
			fr, err := r.ReadFrame()
			if err != nil {
				return
			}
			// Invariant 4: nothing larger than the frame cap gets through,
			// even after decompression.
			if len(fr.Payload) > MaxPayloadSize {
				t.Fatalf("payload of %d bytes exceeds %d", len(fr.Payload), MaxPayloadSize)
			}
			// A frame that was accepted must survive a write/read round trip.
			var buf bytes.Buffer
			if err := NewFrameReadWriter(bufRWC{&buf}).WriteFrame(Frame{Type: fr.Type, Payload: fr.Payload}); err != nil {
				t.Fatalf("re-write of an accepted frame failed: %v", err)
			}
			again, err := NewFrameReadWriter(bufRWC{&buf}).ReadFrame()
			if err != nil || again.Type != fr.Type || !bytes.Equal(again.Payload, fr.Payload) {
				t.Fatalf("round trip mismatch: %v", err)
			}
		}
	})
}

// fuzzMessages are fresh values of every message type the peers decode.
func fuzzMessages() []any {
	return []any{
		&ChatText{}, &ChatAck{}, &ClipSync{}, &FileOffer{}, &FileAccept{},
		&FileChunk{}, &FileComplete{}, &FileCancel{}, &Endpoints{}, &Hello{}, &PairConfirm{},
	}
}

func FuzzUnmarshalMessages(f *testing.F) {
	for _, seed := range []any{
		&ChatText{ID: ID{1}, Text: "hi"},
		&ChatAck{ID: ID{2}},
		&Endpoints{Addrs: []string{"203.0.113.7:5000"}},
		&FileCancel{TransferID: ID{3}, Reason: "user"},
	} {
		b, err := Marshal(seed)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, v := range fuzzMessages() {
			if Unmarshal(data, v) != nil {
				continue
			}
			// Accepted input re-encodes to something that decodes the same.
			b, err := Marshal(v)
			if err != nil {
				t.Fatalf("%T: re-marshal failed: %v", v, err)
			}
			again := reflect.New(reflect.TypeOf(v).Elem()).Interface()
			if err := Unmarshal(b, again); err != nil || !reflect.DeepEqual(again, v) {
				t.Fatalf("%T: round trip mismatch: %v", v, err)
			}
		}
	})
}

var _ io.ReadWriteCloser = bufRWC{}
