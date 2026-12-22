package config_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cosmos/kms/config"
)

// rawBytesCfg returns a valid config whose only chain carries rawBytes, a YAML
// block indented under the chain entry.
func rawBytesCfg(rawBytes string) string {
	return `
chains:
  - id: c1
` + rawBytes + `
validators:
  - chain_id: c1
    addr: tcp://127.0.0.1:1
    identity_key: i

keys:
  - chain_ids: [c1]
    key_file: k
`
}

func loadRawBytes(t *testing.T, rawBytes string) (*config.Config, error) {
	t.Helper()
	cfgPath, home := writeCfg(t, rawBytesCfg(rawBytes))
	c, err := config.Load(cfgPath)
	require.NoError(t, err)
	return c, c.Validate(home)
}

func TestRawBytesDisabledByDefault(t *testing.T) {
	c, err := loadRawBytes(t, "")
	require.NoError(t, err)
	require.False(t, c.Chains[0].RawBytes.Enabled)
}

func TestRawBytesEnabledWithListedIDs(t *testing.T) {
	c, err := loadRawBytes(t, `    raw_bytes:
      enabled: true
      unique_ids: [compactBlock, compactBlockDigest]
      max_bytes: 4096
`)
	require.NoError(t, err)
	rb := c.Chains[0].RawBytes
	require.True(t, rb.Enabled)
	require.Equal(t, []string{"compactBlock", "compactBlockDigest"}, rb.UniqueIDs)
	require.Equal(t, 4096, rb.MaxBytes)
}

func TestRawBytesConfigRejected(t *testing.T) {
	for name, tc := range map[string]struct{ block, want string }{
		"enabled without unique_ids": {
			block: "    raw_bytes:\n      enabled: true\n",
			want:  "unique_ids",
		},
		"empty unique_id": {
			block: "    raw_bytes:\n      enabled: true\n      unique_ids: [\"\"]\n",
			want:  "empty unique_id",
		},
		"over-long unique_id": {
			block: "    raw_bytes:\n      enabled: true\n      unique_ids: [" +
				strings.Repeat("x", config.MaxRawBytesUniqueIDLen+1) + "]\n",
			want: "longer than",
		},
		"duplicate unique_id": {
			block: "    raw_bytes:\n      enabled: true\n      unique_ids: [a, a]\n",
			want:  "duplicate",
		},
		"max_bytes below -1": {
			block: "    raw_bytes:\n      enabled: true\n      unique_ids: [a]\n      max_bytes: -2\n",
			want:  "max_bytes",
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadRawBytes(t, tc.block)
			require.ErrorContains(t, err, tc.want)
		})
	}
}

func TestRawBytesMaxBytesDefault(t *testing.T) {
	c, err := loadRawBytes(t, `    raw_bytes:
      enabled: true
      unique_ids: [compactBlockDigest]
`)
	require.NoError(t, err)
	require.Equal(t, config.DefaultRawBytesMaxBytes, c.Chains[0].RawBytes.MaxBytes)
	require.Equal(t, 4096, config.DefaultRawBytesMaxBytes)
}

func TestRawBytesMaxBytesUnlimited(t *testing.T) {
	c, err := loadRawBytes(t, `    raw_bytes:
      enabled: true
      unique_ids: [compactBlock]
      max_bytes: -1
`)
	require.NoError(t, err)
	require.Equal(t, config.RawBytesNoLimit, c.Chains[0].RawBytes.MaxBytes)
}

// The template written by `kms init` documents raw_bytes and stays loadable.
func TestDefaultTemplateDocumentsRawBytes(t *testing.T) {
	require.Contains(t, config.DefaultTemplate, "raw_bytes:")
	require.Contains(t, config.DefaultTemplate, "compactBlockDigest")
}
