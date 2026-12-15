package ipc

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func FuzzReadMessage(f *testing.F) {
	var buf bytes.Buffer
	if err := writeMessage(&buf, &request{ID: 1, Method: MethodStatus}); err != nil {
		f.Fatal(err)
	}
	f.Add(buf.Bytes())
	f.Add([]byte{0, 0, 0, 1, 0xa0})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, v := range []any{&request{}, &response{}} {
			r := bytes.NewReader(data)
			for {
				err := readMessage(r, v)
				if err == nil {
					continue
				}
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
					errors.Is(err, ErrMessageTooLarge) || errors.Is(err, errProtocol) {
					break
				}
				t.Fatalf("unexpected error kind: %v", err)
			}
		}
	})
}
