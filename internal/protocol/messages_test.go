package protocol

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

func TestMessagesCBORRoundTrip(t *testing.T) {
	id := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	hash := [32]byte{0xAA, 0xBB}
	tests := []struct {
		name string
		in   any
		out  any
	}{
		{"ChatText", &ChatText{ID: id, SentAtUnixMs: 1_732_000_000_000, Text: "привет"}, &ChatText{}},
		{"ChatAck", &ChatAck{ID: id}, &ChatAck{}},
		{"ClipSync", &ClipSync{Seq: 7, MIME: "text/plain", Data: []byte("clip")}, &ClipSync{}},
		{"FileOffer", &FileOffer{TransferID: id, Name: "report.pdf", Size: 1 << 30, IsDir: false, Hash: hash}, &FileOffer{}},
		{"FileAccept", &FileAccept{TransferID: id, Offset: 4096}, &FileAccept{}},
		{"FileChunk", &FileChunk{TransferID: id, Offset: 8192, Data: bytes.Repeat([]byte{1}, 512)}, &FileChunk{}},
		{"FileComplete", &FileComplete{TransferID: id, Hash: hash}, &FileComplete{}},
		{"Hello trusted", &Hello{Trusted: true}, &Hello{}},
		{"Hello untrusted", &Hello{}, &Hello{}},
		{"PairConfirm", &PairConfirm{}, &PairConfirm{}},
		{"FileCancel", &FileCancel{TransferID: id, Reason: "declined"}, &FileCancel{}},
		{"Endpoints", &Endpoints{Addrs: []string{"203.0.113.5:4000", "[2001:db8::1]:4000"}}, &Endpoints{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Act
			data, err := Marshal(tt.in)
			if err != nil {
				t.Fatalf("Marshal() error = %v", err)
			}
			err = Unmarshal(data, tt.out)

			// Assert
			if err != nil {
				t.Fatalf("Unmarshal() error = %v", err)
			}
			if !reflect.DeepEqual(tt.in, tt.out) {
				t.Fatalf("round trip mismatch:\n got  %+v\n want %+v", tt.out, tt.in)
			}
		})
	}
}

func TestMarshalIsDeterministic(t *testing.T) {
	msg := &FileOffer{Name: "a", Size: 1}

	a, errA := Marshal(msg)
	b, errB := Marshal(msg)

	if errA != nil || errB != nil {
		t.Fatalf("Marshal() errors: %v, %v", errA, errB)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("Marshal() produced different encodings for the same value")
	}
}

func TestUnmarshalRejectsHostileInput(t *testing.T) {
	deep := bytes.Repeat([]byte{0x81}, 64) // 64 nested one-element arrays
	deep = append(deep, 0x00)
	tests := []struct {
		name string
		data []byte
	}{
		{"trailing bytes", append(mustMarshal(t, &ChatAck{}), 0x00)},
		{"duplicate map key", []byte{0xa2, 0x01, 0x01, 0x01, 0x02}},
		{"excessive nesting", deep},
		{"indefinite length", []byte{0x9f, 0x01, 0xff}},
		{"truncated", []byte{0xa1, 0x01}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v any

			err := Unmarshal(tt.data, &v)

			if !errors.Is(err, ErrDecode) {
				t.Fatalf("Unmarshal() error = %v, want ErrDecode", err)
			}
		})
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
