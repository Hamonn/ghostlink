package protocol

import (
	"errors"
	"fmt"
	"sync"

	"github.com/klauspost/compress/zstd"
)

var (
	ErrDecompress           = errors.New("protocol: invalid zstd payload")
	ErrDecompressedTooLarge = errors.New("protocol: decompressed payload exceeds 4 MiB limit")
)

// zstdCodec holds a stateless encoder/decoder pair. EncodeAll and DecodeAll
// are safe for concurrent use, so one instance serves the whole process.
type zstdCodec struct {
	enc *zstd.Encoder
	dec *zstd.Decoder
}

var sharedZstd = sync.OnceValues(func() (*zstdCodec, error) {
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, fmt.Errorf("protocol: init zstd encoder: %w", err)
	}
	dec, err := zstd.NewReader(nil,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxMemory(MaxPayloadSize),
		zstd.WithDecoderMaxWindow(MaxPayloadSize),
	)
	if err != nil {
		return nil, fmt.Errorf("protocol: init zstd decoder: %w", err)
	}
	return &zstdCodec{enc: enc, dec: dec}, nil
})

func compress(p []byte) ([]byte, error) {
	c, err := sharedZstd()
	if err != nil {
		return nil, err
	}
	return c.enc.EncodeAll(p, nil), nil
}

// decompress inflates p, refusing anything that would exceed MaxPayloadSize.
func decompress(p []byte) ([]byte, error) {
	c, err := sharedZstd()
	if err != nil {
		return nil, err
	}
	out, err := c.dec.DecodeAll(p, nil)
	switch {
	case errors.Is(err, zstd.ErrDecoderSizeExceeded), errors.Is(err, zstd.ErrWindowSizeExceeded):
		return nil, fmt.Errorf("%w: %w", ErrDecompressedTooLarge, err)
	case err != nil:
		return nil, fmt.Errorf("%w: %w", ErrDecompress, err)
	case len(out) > MaxPayloadSize:
		return nil, fmt.Errorf("%w: %d bytes", ErrDecompressedTooLarge, len(out))
	}
	return out, nil
}
