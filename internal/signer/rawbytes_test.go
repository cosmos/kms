package signer_test

import (
	"encoding/hex"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cosmos/kms/internal/signer"
)

// Vectors from celestia-core v0.39.3 types.RawBytesMessageSignBytes.
func TestRawBytesSignBytesMatchesCelestiaCore(t *testing.T) {
	got, err := signer.RawBytesSignBytes("celestia", "compactBlock", []byte{0x0a, 0x0b, 0xff})
	require.NoError(t, err)
	require.Equal(t,
		"434f4d45543a3a5241575f42595445533a3a5349474e1d0a0863656c657374696112030a0bff1a0c636f6d70616374426c6f636b",
		hex.EncodeToString(got))

	long := make([]byte, 300)
	for i := range long {
		long[i] = byte(i)
	}
	got, err = signer.RawBytesSignBytes("mocha-4", "blob", long)
	require.NoError(t, err)
	want := "434f4d45543a3a5241575f42595445533a3a5349474ebe020a076d6f6368612d3412ac02" +
		hex.EncodeToString(long) + "1a04626c6f62"
	require.Equal(t, want, hex.EncodeToString(got))
}

func TestRawBytesSignBytesRejectsEmptyFields(t *testing.T) {
	for _, tc := range []struct {
		chain, unique string
		raw           []byte
	}{
		{"", "u", []byte{1}},
		{"c", "", []byte{1}},
		{"c", "u", nil},
	} {
		_, err := signer.RawBytesSignBytes(tc.chain, tc.unique, tc.raw)
		require.Error(t, err)
	}
}

func TestChainSignerSignRawBytes(t *testing.T) {
	cs, pub, state := newSigner(t)
	before, err := os.ReadFile(state)
	require.NoError(t, err)

	sig, err := cs.SignRawBytes(chainID, "compactBlock", []byte("block"))
	require.NoError(t, err)
	msg, err := signer.RawBytesSignBytes(chainID, "compactBlock", []byte("block"))
	require.NoError(t, err)
	require.True(t, pub.VerifySignature(msg, sig))

	// Raw bytes carry no height/round/step: the double-sign floor is untouched.
	after, err := os.ReadFile(state)
	require.NoError(t, err)
	require.Equal(t, before, after)

	_, err = cs.SignRawBytes("other-chain", "compactBlock", []byte("block"))
	require.ErrorContains(t, err, "other-chain")
	_, err = cs.SignRawBytes(chainID, "", []byte("block"))
	require.Error(t, err)
}
