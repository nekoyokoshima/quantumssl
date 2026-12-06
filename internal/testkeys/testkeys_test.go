package testkeys_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/testkeys"
)

// G15: every private-key format is detected, and certificates and public keys are not.
func TestContainsPrivateKey_AllFormats(t *testing.T) {
	t.Parallel()
	set := testkeys.New(t)
	keys := set.Keys(t)
	require.Len(t, keys, 26)
	for _, k := range keys {
		assert.True(t, certs.ContainsPrivateKey(k.Data), k.Name)
	}
	for _, c := range set.Certificates() {
		assert.False(t, certs.ContainsPrivateKey(c.Data), c.Name)
	}
}
