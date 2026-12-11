package wire_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cosmos/kms/internal/wire"
)

func TestRoundTrip(t *testing.T) {
	long := make([]byte, 200)
	var b []byte
	b = wire.AppendBytes(b, 1, []byte("abc"))
	b = wire.AppendVarint(b, 2, 300)
	b = wire.AppendBytes(b, 20, long)
	fields, err := wire.Fields(b)
	require.NoError(t, err)
	require.Equal(t, []wire.Field{
		{Num: 1, Type: wire.BytesType, Bytes: []byte("abc")},
		{Num: 2, Type: wire.VarintType, Varint: 300},
		{Num: 20, Type: wire.BytesType, Bytes: long},
	}, fields)
}

func TestFieldsSkipsFixedWidthFields(t *testing.T) {
	b := []byte{1<<3 | wire.Fixed64, 1, 2, 3, 4, 5, 6, 7, 8, 2<<3 | wire.Fixed32, 1, 2, 3, 4}
	fields, err := wire.Fields(b)
	require.NoError(t, err)
	require.Len(t, fields, 2)
}

func TestFieldsRejectsMalformedInput(t *testing.T) {
	for _, b := range [][]byte{
		{0x0a, 0x05, 'a'},        // length past the end
		{0x80},                   // truncated tag
		{0x08},                   // missing varint
		{0x08, 0x80},             // truncated varint
		{0x00, 0x00},             // field number 0
		{1<<3 | 3},               // group wire type
		{1<<3 | wire.Fixed64, 1}, // short fixed64
		{1<<3 | wire.Fixed32, 1}, // short fixed32
	} {
		_, err := wire.Fields(b)
		require.ErrorIs(t, err, wire.ErrMalformed, "%x", b)
	}
}
