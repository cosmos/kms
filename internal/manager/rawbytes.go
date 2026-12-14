package manager

import (
	"errors"
	"fmt"

	"github.com/cometbft/cometbft/types"

	"github.com/cosmos/kms/config"
	"github.com/cosmos/kms/internal/signer"
	"github.com/cosmos/kms/internal/wire"
)

// celestia-core extends the privval Message oneof with SignRawBytes, used to
// sign Celestia compact blocks. CometBFT's generated Message has no such
// variant and drops it on decode, so these requests are recognized and
// answered from the raw frame.
const (
	fieldSignRawBytesRequest    = 9
	fieldSignedRawBytesResponse = 10
)

// rawFrame carries one undecoded privval message through protoio's
// length-delimited reader and writer.
type rawFrame struct{ bytes []byte }

func (f *rawFrame) Reset()         { f.bytes = nil }
func (f *rawFrame) String() string { return fmt.Sprintf("rawFrame(%d bytes)", len(f.bytes)) }
func (*rawFrame) ProtoMessage()    {}

// Unmarshal copies buf: protoio's reader reuses it for the next message.
func (f *rawFrame) Unmarshal(buf []byte) error {
	f.bytes = append([]byte(nil), buf...)
	return nil
}

func (f *rawFrame) Size() int                       { return len(f.bytes) }
func (f *rawFrame) MarshalTo(b []byte) (int, error) { return copy(b, f.bytes), nil }

type signRawBytesRequest struct {
	chainID  string
	rawBytes []byte
	uniqueID string
}

// parseSignRawBytesRequest returns the request when frame is a Message with
// sign_raw_bytes_request set, and ok = false for any other message.
func parseSignRawBytesRequest(frame []byte) (req signRawBytesRequest, ok bool, err error) {
	fields, err := wire.Fields(frame)
	if err != nil {
		return req, false, err
	}
	var body []byte
	for _, f := range fields {
		if f.Num == fieldSignRawBytesRequest && f.Type == wire.BytesType {
			body, ok = f.Bytes, true
		}
	}
	if !ok {
		return req, false, nil
	}
	fields, err = wire.Fields(body)
	if err != nil {
		return req, true, err
	}
	for _, f := range fields {
		if f.Type != wire.BytesType {
			continue
		}
		switch f.Num {
		case 1:
			req.chainID = string(f.Bytes)
		case 2:
			req.rawBytes = append([]byte(nil), f.Bytes...)
		case 3:
			req.uniqueID = string(f.Bytes)
		}
	}
	return req, true, nil
}

// signedRawBytesResponse encodes Message{signed_raw_bytes_response:
// SignedRawBytesResponse{signature = 1, error = 2}}, the error as
// RemoteSignerError{code = 1, description = 2}.
func signedRawBytesResponse(signature []byte, errDesc string) []byte {
	var resp []byte
	if len(signature) > 0 {
		resp = wire.AppendBytes(resp, 1, signature)
	}
	if errDesc != "" {
		resp = wire.AppendBytes(resp, 2, wire.AppendBytes(nil, 2, []byte(errDesc)))
	}
	return wire.AppendBytes(nil, fieldSignedRawBytesResponse, resp)
}

var errRawBytesUnsupported = errors.New("SignRawBytes is not supported by this signer")

// checkRawBytesPolicy returns an error when the chain's raw_bytes policy
// refuses req.
func checkRawBytesPolicy(policy config.RawBytes, req signRawBytesRequest, chainID string) error {
	switch {
	case !policy.Enabled:
		return fmt.Errorf("SignRawBytes is disabled for chain %q (set raw_bytes.enabled)", chainID)
	case len(req.uniqueID) > config.MaxRawBytesUniqueIDLen:
		return fmt.Errorf("unique_id is too long: %d bytes, max %d", len(req.uniqueID), config.MaxRawBytesUniqueIDLen)
	case !policy.Allows(req.uniqueID):
		return fmt.Errorf("unique_id %q is not allowed (add it to raw_bytes.unique_ids)", req.uniqueID)
	case policy.MaxBytes > 0 && len(req.rawBytes) > policy.MaxBytes:
		return fmt.Errorf("raw_bytes is %d bytes, more than max_bytes %d", len(req.rawBytes), policy.MaxBytes)
	}
	return nil
}

// handleSignRawBytes signs req with pv when the chain's raw_bytes policy allows
// it, as celestia-core's DefaultValidationRequestHandler does: the request's
// chain ID must be the connection's. Failures are answered with a
// RemoteSignerError and returned.
func handleSignRawBytes(pv types.PrivValidator, policy config.RawBytes, req signRawBytesRequest, chainID string) ([]byte, error) {
	if err := checkRawBytesPolicy(policy, req, chainID); err != nil {
		return signedRawBytesResponse(nil, "unable to sign raw bytes: "+err.Error()), err
	}
	rs, ok := pv.(signer.RawBytesSigner)
	if !ok {
		return signedRawBytesResponse(nil, errRawBytesUnsupported.Error()), errRawBytesUnsupported
	}
	if req.chainID != chainID {
		err := fmt.Errorf("want chainID: %s, got chainID: %s", chainID, req.chainID)
		return signedRawBytesResponse(nil, "unable to sign raw bytes: "+err.Error()), err
	}
	sig, err := rs.SignRawBytes(chainID, req.uniqueID, req.rawBytes)
	if err != nil {
		return signedRawBytesResponse(nil, "unable to sign raw bytes: "+err.Error()), err
	}
	return signedRawBytesResponse(sig, ""), nil
}
