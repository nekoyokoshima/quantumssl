package rating_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
)

// TestProfileNotes checks G65 (D-123): under NIST, TLS 1.2 and SHA-224 carry their own note and
// not the generic Interim note; under CNSA 2.0 nothing changes.
func TestProfileNotes(t *testing.T) {
	t.Parallel()
	ep := rating.Endpoint{
		Protocols: []string{algo.TLS12, algo.TLS13}, KeyExchanges: groups("X25519MLKEM768"), Ciphers: []string{"AES-256-GCM"},
		EarlyData: algo.No, Cert: chain(rsaKey(3072), rsaKey(3072), rsaKey(3072), sigRSA("SHA-224")),
	}
	detail := func(res *rating.Result, category, item string) string {
		for _, f := range res.Findings {
			if f.Category == category && (item == "" || f.Item == item) {
				return f.Detail
			}
		}
		t.Fatalf("no %s finding", category)
		return ""
	}
	nistRes := rate(t, ep, nist)
	assert.Equal(t, "Agencies must support TLS 1.3 by 2 January 2030 (NIST IR 8547 §4)", detail(nistRes, "protocol", algo.TLS12))
	assert.Equal(t, "112-bit collision strength: NIST disallows it in 2030", detail(nistRes, "signature", ""))
	cnsaRes := rate(t, ep, cnsa2)
	assert.Equal(t, "Only where TLS 1.3 is impossible, following CNSA 1.0 (RFC 9151). CNSA 1.0 only: allowed as an interim measure; include in the mitigation plan (advisory §6).",
		detail(cnsaRes, "protocol", algo.TLS12))
}
