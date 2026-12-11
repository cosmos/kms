package signer

import (
	"errors"
	"fmt"

	"github.com/cosmos/kms/internal/wire"
)

// RawBytesSignBytesPrefix separates raw-bytes signatures from consensus
// signatures. Vote and proposal sign bytes start with a varint length, so no
// raw-bytes signature can be replayed as a vote or a proposal.
const RawBytesSignBytesPrefix = "COMET::RAW_BYTES::SIGN"

// RawBytesSignBytes returns the bytes signed for a SignRawBytes request, the
// same as celestia-core's types.RawBytesMessageSignBytes: the prefix, then the
// length-delimited protobuf SignRawBytesRequest{chain_id = 1, raw_bytes = 2,
// unique_id = 3}.
func RawBytesSignBytes(chainID, uniqueID string, rawBytes []byte) ([]byte, error) {
	switch {
	case chainID == "":
		return nil, errors.New("chainID cannot be empty")
	case uniqueID == "":
		return nil, errors.New("uniqueID cannot be empty")
	case len(rawBytes) == 0:
		return nil, errors.New("rawBytes cannot be empty")
	}
	var req []byte
	req = wire.AppendBytes(req, 1, []byte(chainID))
	req = wire.AppendBytes(req, 2, rawBytes)
	req = wire.AppendBytes(req, 3, []byte(uniqueID))
	return wire.AppendDelimited([]byte(RawBytesSignBytesPrefix), req), nil
}

// RawBytesSigner is implemented by signers that serve SignRawBytes requests
// (celestia-core's privval extension, used for Celestia compact blocks).
type RawBytesSigner interface {
	SignRawBytes(chainID, uniqueID string, rawBytes []byte) ([]byte, error)
}

var _ RawBytesSigner = (*ChainSigner)(nil)

// SignRawBytes signs RawBytesSignBytes(chainID, uniqueID, rawBytes) with the
// chain's key. Raw bytes carry no height, round or step, so the double-sign
// state is neither checked nor changed, as in celestia-core's FilePV.
func (c *ChainSigner) SignRawBytes(chainID, uniqueID string, rawBytes []byte) ([]byte, error) {
	if chainID != c.chainID {
		return nil, fmt.Errorf("chain ID mismatch: signer is for %q, request is for %q", c.chainID, chainID)
	}
	msg, err := RawBytesSignBytes(chainID, uniqueID, rawBytes)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fpv.Key.PrivKey.Sign(msg)
}
