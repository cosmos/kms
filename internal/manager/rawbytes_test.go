package manager

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/libs/protoio"
	privvalproto "github.com/cometbft/cometbft/proto/tendermint/privval"
	"github.com/cometbft/cometbft/types"
	"github.com/cosmos/kms/config"
	"github.com/cosmos/kms/internal/signer"
	"github.com/cosmos/kms/internal/wire"
	"github.com/stretchr/testify/require"
)

const testChain = "raw-chain"

type memSigner struct{ priv crypto.PrivKey }

func (m memSigner) PubKey() []byte                                   { return m.priv.PubKey().Bytes() }
func (m memSigner) Scheme() config.Algorithm                         { return config.AlgoED25519 }
func (m memSigner) Sign(_ context.Context, b []byte) ([]byte, error) { return m.priv.Sign(b) }
func (m memSigner) Close() error                                     { return nil }

// encodeSignRawBytesRequest encodes Message{sign_raw_bytes_request (9)} as
// celestia-core sends it.
func encodeSignRawBytesRequest(chainID, uniqueID string, raw []byte) []byte {
	var req []byte
	req = wire.AppendBytes(req, 1, []byte(chainID))
	req = wire.AppendBytes(req, 2, raw)
	req = wire.AppendBytes(req, 3, []byte(uniqueID))
	return wire.AppendBytes(nil, 9, req)
}

// decodeSignedRawBytesResponse decodes Message{signed_raw_bytes_response
// (10)}: the signature and the RemoteSignerError description, if any.
func decodeSignedRawBytesResponse(t *testing.T, frame []byte) (sig []byte, desc string) {
	t.Helper()
	fields, err := wire.Fields(frame)
	require.NoError(t, err)
	require.Len(t, fields, 1)
	require.Equal(t, uint64(10), fields[0].Num, "response is not a SignedRawBytesResponse")
	body, err := wire.Fields(fields[0].Bytes)
	require.NoError(t, err)
	for _, f := range body {
		switch f.Num {
		case 1:
			sig = f.Bytes
		case 2:
			e, err := wire.Fields(f.Bytes)
			require.NoError(t, err)
			for _, ef := range e {
				if ef.Num == 2 {
					desc = string(ef.Bytes)
				}
			}
			if desc == "" {
				desc = "<empty error>"
			}
		}
	}
	return sig, desc
}

// serve runs serveConn on one end of a pipe and returns the other end.
func serve(t *testing.T, pv types.PrivValidator) net.Conn {
	t.Helper()
	return serveWithPolicy(t, pv, config.RawBytes{
		Enabled:   true,
		UniqueIDs: []string{"compactBlock", "compactBlockDigest"},
	})
}

// serveWithPolicy is serve with the chain's raw_bytes policy.
func serveWithPolicy(t *testing.T, pv types.PrivValidator, policy config.RawBytes) net.Conn {
	t.Helper()
	ours, theirs := net.Pipe()
	m := New(log.NewNopLogger(), nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.serveConn(theirs, testChain, pv, policy, log.NewNopLogger())
	}()
	t.Cleanup(func() {
		_ = ours.Close()
		_ = theirs.Close()
		<-done
	})
	return ours
}

// exchange writes one length-delimited frame and reads the answer frame.
func exchange(t *testing.T, conn net.Conn, frame []byte) []byte {
	t.Helper()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := conn.Write(wire.AppendDelimited(nil, frame))
	require.NoError(t, err)
	var raw rawFrame
	_, err = protoio.NewDelimitedReader(conn, maxRemoteSignerMsgSize).ReadMsg(&raw)
	require.NoError(t, err)
	return raw.bytes
}

func newChainSigner(t *testing.T) (*signer.ChainSigner, crypto.PubKey) {
	t.Helper()
	priv := ed25519.GenPrivKey()
	cs, err := signer.NewChainSigner(testChain, memSigner{priv: priv},
		filepath.Join(t.TempDir(), "state.json"), true)
	require.NoError(t, err)
	return cs, priv.PubKey()
}

func TestServeConnSignsRawBytes(t *testing.T) {
	cs, pub := newChainSigner(t)
	conn := serve(t, cs)

	resp := exchange(t, conn, encodeSignRawBytesRequest(testChain, "compactBlock", []byte("block")))
	sig, desc := decodeSignedRawBytesResponse(t, resp)
	require.Empty(t, desc)
	want, err := signer.RawBytesSignBytes(testChain, "compactBlock", []byte("block"))
	require.NoError(t, err)
	require.True(t, pub.VerifySignature(want, sig))

	// The connection stays usable for consensus requests afterwards.
	var ping privvalproto.Message
	ping.Sum = &privvalproto.Message_PingRequest{PingRequest: &privvalproto.PingRequest{}}
	pingBytes, err := ping.Marshal()
	require.NoError(t, err)
	var pong privvalproto.Message
	require.NoError(t, pong.Unmarshal(exchange(t, conn, pingBytes)))
	require.NotNil(t, pong.GetPingResponse())
}

func TestServeConnRefusesRawBytesForAnotherChain(t *testing.T) {
	cs, _ := newChainSigner(t)
	conn := serve(t, cs)

	sig, desc := decodeSignedRawBytesResponse(t, exchange(t, conn,
		encodeSignRawBytesRequest("other-chain", "compactBlock", []byte("block"))))
	require.Empty(t, sig)
	require.NotEmpty(t, desc)

	sig, desc = decodeSignedRawBytesResponse(t, exchange(t, conn,
		encodeSignRawBytesRequest(testChain, "compactBlock", nil)))
	require.Empty(t, sig)
	require.NotEmpty(t, desc)
}

// noRawBytes is a PrivValidator without SignRawBytes.
type noRawBytes struct{ types.PrivValidator }

func TestServeConnAnswersRawBytesWithAnErrorWhenUnsupported(t *testing.T) {
	cs, _ := newChainSigner(t)
	conn := serve(t, noRawBytes{cs})

	sig, desc := decodeSignedRawBytesResponse(t, exchange(t, conn,
		encodeSignRawBytesRequest(testChain, "compactBlock", []byte("block"))))
	require.Empty(t, sig)
	require.Contains(t, desc, "not supported")
}

// requestRawBytes sends one SignRawBytes request for testChain and returns the
// signature and the error description.
func requestRawBytes(t *testing.T, conn net.Conn, uniqueID string, raw []byte) ([]byte, string) {
	t.Helper()
	return decodeSignedRawBytesResponse(t, exchange(t, conn, encodeSignRawBytesRequest(testChain, uniqueID, raw)))
}

func TestServeConnRefusesRawBytesWhenDisabled(t *testing.T) {
	cs, _ := newChainSigner(t)
	conn := serveWithPolicy(t, cs, config.RawBytes{UniqueIDs: []string{"compactBlock"}})

	sig, desc := requestRawBytes(t, conn, "compactBlock", []byte("block"))
	require.Empty(t, sig)
	require.Contains(t, desc, "disabled")
}

func TestServeConnRawBytesUniqueIDAllowlist(t *testing.T) {
	cs, pub := newChainSigner(t)
	conn := serveWithPolicy(t, cs, config.RawBytes{Enabled: true, UniqueIDs: []string{"compactBlockDigest"}})

	// Listed ID: signed.
	sig, desc := requestRawBytes(t, conn, "compactBlockDigest", []byte("digest"))
	require.Empty(t, desc)
	want, err := signer.RawBytesSignBytes(testChain, "compactBlockDigest", []byte("digest"))
	require.NoError(t, err)
	require.True(t, pub.VerifySignature(want, sig))

	// Unlisted ID: refused.
	sig, desc = requestRawBytes(t, conn, "compactBlock", []byte("block"))
	require.Empty(t, sig)
	require.Contains(t, desc, "not allowed")

	// Over-long ID: refused before the allowlist lookup.
	sig, desc = requestRawBytes(t, conn, strings.Repeat("x", config.MaxRawBytesUniqueIDLen+1), []byte("block"))
	require.Empty(t, sig)
	require.Contains(t, desc, "too long")
}

func TestServeConnRawBytesMaxBytes(t *testing.T) {
	cs, _ := newChainSigner(t)
	conn := serveWithPolicy(t, cs, config.RawBytes{Enabled: true, UniqueIDs: []string{"compactBlockDigest"}, MaxBytes: 4})

	sig, desc := requestRawBytes(t, conn, "compactBlockDigest", []byte("1234"))
	require.Empty(t, desc)
	require.NotEmpty(t, sig)

	sig, desc = requestRawBytes(t, conn, "compactBlockDigest", []byte("12345"))
	require.Empty(t, sig)
	require.Contains(t, desc, "max_bytes")
}

func TestServeConnRawBytesNoLimit(t *testing.T) {
	cs, _ := newChainSigner(t)
	conn := serveWithPolicy(t, cs, config.RawBytes{
		Enabled: true, UniqueIDs: []string{"compactBlock"}, MaxBytes: config.RawBytesNoLimit,
	})

	sig, desc := requestRawBytes(t, conn, "compactBlock", make([]byte, 64*1024))
	require.Empty(t, desc)
	require.NotEmpty(t, sig)
}
