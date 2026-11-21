package storage

import (
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

var (
	encMode cbor.EncMode
	decMode cbor.DecMode
)

func init() {
	var err error
	// Options are static; failure here is a programming error.
	enc := cbor.CoreDetEncOptions()
	enc.Time = cbor.TimeRFC3339Nano // keep nanosecond precision for ordering
	if encMode, err = enc.EncMode(); err != nil {
		panic(fmt.Sprintf("storage: cbor enc mode: %v", err))
	}
	decMode, err = cbor.DecOptions{
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		IndefLength:      cbor.IndefLengthForbidden,
		MaxNestedLevels:  8,
		MaxArrayElements: 1024,
		MaxMapPairs:      64,
	}.DecMode()
	if err != nil {
		panic(fmt.Sprintf("storage: cbor dec mode: %v", err))
	}
}

func encode(v any) ([]byte, error) {
	b, err := encMode.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("storage: encode %T: %w", v, err)
	}
	return b, nil
}

// decode copies out of data, so it is safe on bbolt's transaction-scoped bytes.
func decode(data []byte, v any) error {
	if err := decMode.Unmarshal(data, v); err != nil {
		return fmt.Errorf("storage: decode %T: %w", v, err)
	}
	return nil
}
