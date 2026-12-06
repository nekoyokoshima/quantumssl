package rules_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// No report shows an internal code (owner's review of the G43 goldens): statuses, categories,
// protocols and profiles in words.
func TestWords(t *testing.T) {
	t.Parallel()
	for s, w := range map[rules.Status]string{rules.Pass: "Pass", rules.Interim: "Interim", rules.PQCNonProfile: "Post-quantum, not in profile",
		rules.Weak: "Weak", rules.Unknown: "Unknown", rules.NotApplicable: "Not applicable", "ODD": "ODD"} {
		assert.Equal(t, w, s.Word())
	}
	for c, w := range map[string]string{"key_exchange": "Key exchange", "leaf_key": "Leaf key", "early_data": "Early data (0-RTT)",
		"revocation_info": "Revocation information", "browser_trust": "Browser trust", "new_thing": "New thing", "": ""} {
		assert.Equal(t, w, rules.CategoryName(c), c)
	}
	assert.Equal(t, "TLS 1.2", rules.ProtocolName("tls1.2"))
	assert.Equal(t, "SSL 2.0", rules.ProtocolName("ssl2"))
	assert.Equal(t, "dtls1.3", rules.ProtocolName("dtls1.3"))
	assert.Equal(t, "TLS 1.3", rules.ItemName("protocol", "tls1.3"))
	assert.Equal(t, "tls1.3", rules.ItemName("cipher", "tls1.3"), "only protocol items are renamed")
	assert.Equal(t, "CNSA 2.0", rules.ProfileName(rules.CNSA2))
	assert.Equal(t, "NIST", rules.ProfileName(rules.NIST))
	assert.Equal(t, "other", rules.ProfileName("other"))
}
