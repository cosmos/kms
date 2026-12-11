// Package wire encodes and decodes the few protobuf wire-format pieces that
// the privval SignRawBytes extension needs: field tags, varints and
// length-delimited fields.
package wire

import (
	"encoding/binary"
	"errors"
)

// Wire types.
const (
	VarintType = 0
	Fixed64    = 1
	BytesType  = 2
	Fixed32    = 5
)

// ErrMalformed reports truncated or invalid protobuf data.
var ErrMalformed = errors.New("malformed protobuf")

// AppendBytes appends field num as a length-delimited field holding v.
func AppendBytes(b []byte, num uint64, v []byte) []byte {
	b = binary.AppendUvarint(b, num<<3|BytesType)
	b = binary.AppendUvarint(b, uint64(len(v)))
	return append(b, v...)
}

// AppendVarint appends field num as a varint field holding v.
func AppendVarint(b []byte, num, v uint64) []byte {
	b = binary.AppendUvarint(b, num<<3|VarintType)
	return binary.AppendUvarint(b, v)
}

// AppendDelimited appends v prefixed with its length as a varint.
func AppendDelimited(b, v []byte) []byte {
	b = binary.AppendUvarint(b, uint64(len(v)))
	return append(b, v...)
}

// Field is one decoded field. Bytes is set for length-delimited fields,
// Varint for varint fields.
type Field struct {
	Num    uint64
	Type   uint64
	Bytes  []byte
	Varint uint64
}

// Fields decodes the top-level fields of a message, in order.
func Fields(b []byte) ([]Field, error) {
	var out []Field
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			return nil, ErrMalformed
		}
		b = b[n:]
		f := Field{Num: tag >> 3, Type: tag & 7}
		if f.Num == 0 {
			return nil, ErrMalformed
		}
		switch f.Type {
		case VarintType:
			v, n := binary.Uvarint(b)
			if n <= 0 {
				return nil, ErrMalformed
			}
			f.Varint, b = v, b[n:]
		case BytesType:
			l, n := binary.Uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) {
				return nil, ErrMalformed
			}
			f.Bytes, b = b[n:n+int(l)], b[n+int(l):]
		case Fixed64:
			if len(b) < 8 {
				return nil, ErrMalformed
			}
			b = b[8:]
		case Fixed32:
			if len(b) < 4 {
				return nil, ErrMalformed
			}
			b = b[4:]
		default:
			return nil, ErrMalformed
		}
		out = append(out, f)
	}
	return out, nil
}
