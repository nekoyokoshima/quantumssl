package rating_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// TestRemedies_Consistency checks remedies.yaml, rules.yaml, rating.yaml and the Go-named IDs
// against each other both ways: every ID named anywhere exists, and every remedy is used.
func TestRemedies_Consistency(t *testing.T) {
	t.Parallel()
	e := engine(t)
	cfg, r := e.Config(), e.Rules()
	require.NoError(t, cfg.CheckRemedies(r))

	used := map[string]bool{}
	for _, id := range rules.CodeRemedies {
		used[id] = true
	}
	mark := func(m map[rules.Profile]string) {
		for _, id := range m {
			used[id] = true
		}
	}
	for _, e := range r.Protocols {
		mark(e.Remedy)
	}
	for _, e := range r.TLSGroups {
		mark(e.Remedy)
	}
	for _, e := range r.TLS12Kex {
		mark(e.Remedy)
	}
	for _, e := range r.Ciphers {
		mark(e.Remedy)
	}
	for _, e := range r.Hashes {
		mark(e.Remedy)
	}
	for _, e := range r.PublicKeys {
		mark(e.Remedy)
	}
	for _, c := range cfg.Caps {
		mark(c.Remedy)
		assert.NotEmpty(t, c.Summary, c.ID)
	}
	for _, c := range cfg.CertInspection {
		mark(c.Remedy)
		assert.NotEmpty(t, c.Summary, c.ID)
	}
	for id := range r.RemedyDefs() {
		assert.True(t, used[id], "remedy %s is not used", id)
	}
	// Every Go-named remedy of a finding QuantumSSL builds has an issue phrase, except the
	// Unknown ones and the weak key, which use the category's subject and status phrase.
	for _, id := range rules.CodeRemedies {
		if strings.HasPrefix(id, "unknown-") || id == rules.RemedyKeyWeak {
			continue
		}
		assert.NotEmpty(t, cfg.Summary.Issues[id], id)
	}
	// Source keys that remedies.yaml cites from the rating guide read the same in both files.
	for _, k := range []string{"ADV-4", "ADV-5", "ADV-6", "PRG-2.1", "PRG-3.5", "PRG-4", "PRG-5", "PRG-6", "SSL-CI"} {
		assert.Equal(t, cfg.Sources[k], r.Sources[k], k)
	}
}

// TestRemedies_ConfigRejects checks the rating.yaml refusals for remedies and summary phrases.
func TestRemedies_ConfigRejects(t *testing.T) {
	t.Parallel()
	base := ratingYAML(t)
	cases := []struct{ from, to, want string }{
		{`remedy: {cnsa2: cap-r11, nist: cap-r11}`, `remedy: {cnsa2: cap-r11}`, "caps/R11: no remedy for profile nist"},
		{`summary: "the root of trust is weaker than RSA 2048"`, `summary: ""`, "caps/R11: no summary phrase"},
		{`summary: "Fails because the certificate has expired"`, `summary: ""`, "cert_inspection/CI-EXPIRED: no summary lead"},
		{`    nothing_unknown: {cnsa2: "some items could not be checked", nist: "some items could not be checked"}`, ``, "summary.requirements/nothing_unknown: no phrase"},
		{`    revocation_info: "revocation information"`, ``, "summary.subjects: no subject for revocation_info"},
		{`  category_order: [key_exchange, protocol,`, `  category_order: [protocol,`, "summary.category_order"},
		{`    UNKNOWN: {cnsa2: "could not be classified", nist: "could not be classified"}`, ``, "summary.status_phrases/UNKNOWN"},
	}
	for _, c := range cases {
		require.Contains(t, base, c.from)
		_, err := rating.ParseConfig([]byte(strings.Replace(base, c.from, c.to, 1)))
		require.Error(t, err, c.want)
		assert.Contains(t, err.Error(), c.want)
	}
	cfg, err := rating.ParseConfig([]byte(strings.Replace(base, "remedy: {cnsa2: cap-r11, nist: cap-r11}", "remedy: {cnsa2: cap-r11, nist: nope}", 1)))
	require.NoError(t, err, "IDs are checked against the rules, not by the parser")
	assert.ErrorContains(t, cfg.CheckRemedies(engine(t).Rules()), `caps/R11: unknown remedy "nope" for nist`)
}
