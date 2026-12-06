package rules_test

// Phase 3d security review (review 6): properties of the remedies data that hold, kept as tests
// so they stay true.

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// review6InternalRef is what public mode must not show (internal/server internalRefRE, D-099),
// plus CLI flags; the guides cited by name are removed before matching, as there.
var review6InternalRef = regexp.MustCompile(`spec/|docs/|DECISIONS|\bD-\d{3}\b|\bQ-\d+\b|rating guide|go\.sum|golang\.org/|github\.com/|_over_|min_of_|day\(s\)|(^|\s)--[a-z]`)

func review6Refs(s string) []string {
	s = strings.NewReplacer("QuantumSSL rating guide", "", "SSL Labs rating guide", "").Replace(s)
	return review6InternalRef.FindAllString(s, -1)
}

// Every remedy wording, every position, every plan line and every source text a remedy or plan
// line cites is free of internal references. Public mode filters the "sources" lists but not a
// remedy's "text" (R6-I1), so the wording itself must stay clean.
func TestReview6Props_RemedyDataNoInternalReferences(t *testing.T) {
	t.Parallel()
	r := load(t)
	n := 0
	for id := range r.RemedyDefs() {
		for _, pos := range rules.Positions {
			rem, ok := r.Remedy(id, pos, "x25519")
			require.True(t, ok, id)
			assert.Empty(t, review6Refs(rem.Text), "%s/%s: %q", id, pos, rem.Text)
			for _, k := range rem.Sources {
				assert.Empty(t, review6Refs(r.SourceText(k)), "%s: source %s", id, k)
			}
			n++
		}
	}
	assert.Greater(t, n, 100)
	for _, line := range []string{"tls", "pki", "unknown", "interim"} {
		for _, p := range rules.Profiles {
			assert.Empty(t, review6Refs(r.PlanText(line, p)), "%s/%s", line, p)
		}
	}
}

// {name} is filled only from QuantumSSL's own tables: an algorithm the tables do not know (a
// name a server or certificate reported) leaves Name empty and names an "unknown-*" remedy, whose
// wording has no {name}; and no remedy the Go code names uses {name}.
func TestReview6Props_NameOnlyFromTables(t *testing.T) {
	t.Parallel()
	r := load(t)
	const evil = "<evil>|`x`[y](javascript:z)"
	for _, p := range rules.Profiles {
		cls := map[string]rules.Classification{
			"protocol":  r.Protocol(evil, p),
			"group":     r.KeyExchange(algo.KeyExchange{Kind: algo.KexGroup, Group: evil}, p),
			"kex":       r.KeyExchange(algo.KeyExchange{Kind: evil}, p),
			"cipher":    r.Cipher(evil, p),
			"hash":      r.Hash(evil, p),
			"key":       r.Key(algo.Key{Family: algo.Family(evil)}, p, rules.ContextPKI),
			"signature": r.Signature(algo.Signature{Name: evil, Family: algo.FamilyUnknown}, p, rules.ContextPKI),
			"sig hash":  r.Signature(algo.Signature{Name: evil, Family: algo.FamilyRSA, Hash: evil}, p, rules.ContextPKI),
		}
		for what, c := range cls {
			assert.Empty(t, c.Name, "%s/%s", what, p)
			require.NotEmpty(t, c.Remedy, "%s/%s", what, p)
			for _, pos := range rules.Positions {
				rem, ok := r.Remedy(c.Remedy, pos, c.Name)
				require.True(t, ok, what)
				assert.NotContains(t, rem.Text, "evil", what)
				assert.NotContains(t, rem.Text, "{name}", what)
				assert.NotContains(t, rem.Text, "  ", "%s: no empty {name}", what)
			}
		}
	}
	for _, id := range rules.CodeRemedies {
		for _, pos := range rules.Positions {
			rem, ok := r.Remedy(id, pos, "NAMEMARK")
			require.True(t, ok, id)
			assert.NotContains(t, rem.Text, "NAMEMARK", "%s: the Go code fills no name", id)
		}
	}
}
