package rules_test

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// TestTLSClients checks the client views and their provenance (D-085).
func TestTLSClients(t *testing.T) {
	t.Parallel()
	r := load(t)
	c, ok := r.TLSClient(rules.ClientChrome)
	require.True(t, ok)
	assert.Equal(t, "Chrome 150", c.MLDSADefaultSince)
	assert.Equal(t, "9fff907a3d4b6615c200a6f5fca5edcdd307dc28", c.ChromiumCommit)
	assert.Equal(t, []uint16{0x0904, 0x0905, 0x0906}, c.SignatureAlgorithms[:3], "Chrome lists ML-DSA first")
	m, ok := r.TLSClient(rules.ClientMLDSA)
	require.True(t, ok)
	assert.Equal(t, []uint16{0x0906, 0x0905, 0x0904}, m.SignatureAlgorithms)
	_, ok = r.TLSClient("firefox")
	assert.False(t, ok)
}

func TestLoadTLSClients_RejectsInvalid(t *testing.T) {
	t.Parallel()
	base, err := os.ReadFile("tls_clients.yaml")
	require.NoError(t, err)
	doc := string(base)
	cases := []struct{ name, old, new, want string }{
		{"unknown field", `    title: "Chrome"`, "    title: \"Chrome\"\n    colour: red", "field colour not found"},
		{"unknown source", "source: [CNSA-TLS, DEC]", "source: [NOPE]", `unknown source key "NOPE"`},
		{"no list", "signature_algorithms: [0x0906, 0x0905, 0x0904]", "signature_algorithms: []", "signature_algorithms are required"},
		{"duplicate id", "id: chrome", "id: ml-dsa", "duplicate id"},
		{"chrome missing", "id: chrome", "id: firefox", "chrome: missing"},
		{"not YAML", "tls_clients:", "tls_clients: [", "decode"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, 1, strings.Count(doc, tc.old), "test setup: %q must occur once", tc.old)
			r, err := rules.Parse(rulesYAML(t))
			require.NoError(t, err)
			err = r.LoadTLSClients([]byte(strings.Replace(doc, tc.old, tc.new, 1)))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}
