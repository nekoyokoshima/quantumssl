package rating_test

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
)

func ratingYAML(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("rating.yaml")
	require.NoError(t, err)
	return string(b)
}

func TestParseConfig_Embedded(t *testing.T) {
	t.Parallel()
	cfg, err := rating.ParseConfig([]byte(ratingYAML(t)))
	require.NoError(t, err)
	assert.Equal(t, 100, cfg.Weights.Protocol+cfg.Weights.KeyExchange+cfg.Weights.Authentication+cfg.Weights.Cipher)
	assert.Len(t, cfg.Caps, 15, "R1 to R15")
	assert.Len(t, cfg.Checklist.Actions, 6)
}

// TestParseConfig_RejectsInvalid checks that the loader enforces the data rules (every row has a
// source and both profiles, predicates exist, weights sum to 100, and so on).
func TestParseConfig_RejectsInvalid(t *testing.T) {
	t.Parallel()
	doc := ratingYAML(t)
	cases := []struct {
		name, old, new, wantErr string
	}{
		{"unknown-field", "rating_version:", "bogus: 1\nrating_version:", "field bogus not found"},
		{"no-version", `rating_version: "`, `rating_version: "" # "`, "rating_version is empty"},
		{"grade-order", "order: [A+, A, A-, B, C, D, E, F]", "order: [A+, A, B, C, D, E, F]", "grades.order is missing A-"},
		{"threshold-grade", "{min: 80, grade: A}", "{min: 80, grade: Z}", `unknown grade "Z"`},
		{"threshold-order", "{min: 65, grade: B}", "{min: 95, grade: B}", "descending order"},
		{"threshold-end", "{min: 0,  grade: F}", "{min: 5,  grade: F}", "must end with min 0"},
		{"precedence", "special_precedence: [F, T, M]", "special_precedence: [F, T]", "must list F, T and M"},
		{"weights", "{protocol: 25, key_exchange: 30, authentication: 20, cipher: 25, source: [PRG-3.1]}", "{protocol: 30, key_exchange: 30, authentication: 20, cipher: 25, source: [PRG-3.1]}", "weights must sum to 100"},
		{"baseline-weights", "{protocol: 30, key_exchange: 30, cipher: 40, source: [SSL-T2]}", "{protocol: 30, key_exchange: 30, cipher: 30, source: [SSL-T2]}", "baseline.weights"},
		{"method", "method: best_plus_worst_over_2\n  source: [PRG-3.2]", "method: average\n  source: [PRG-3.2]", `unknown method "average"`},
		{"row-source", "{match: {protocol: tls1.3}, score: {cnsa2: 100, nist: 100}, source: [PRG-3.2, ADV-2]}", "{match: {protocol: tls1.3}, score: {cnsa2: 100, nist: 100}}", "protocol row 1: no source"},
		{"row-source-key", "{match: {protocol: tls1.3}, score: {cnsa2: 100, nist: 100}, source: [PRG-3.2, ADV-2]}", "{match: {protocol: tls1.3}, score: {cnsa2: 100, nist: 100}, source: [NOPE]}", `unknown source key "NOPE"`},
		{"row-profile", "{match: {protocol: tls1.3}, score: {cnsa2: 100, nist: 100}", "{match: {protocol: tls1.3}, score: {cnsa2: 100}", "no score for profile nist"},
		{"row-range", "{match: {protocol: tls1.3}, score: {cnsa2: 100, nist: 100}", "{match: {protocol: tls1.3}, score: {cnsa2: 101, nist: 100}", "out of range"},
		{"row-unknown-profile", "{match: {protocol: tls1.3}, score: {cnsa2: 100, nist: 100}", "{match: {protocol: tls1.3}, score: {cnsa2: 100, nist: 100, fips: 1}", `unknown profile "fips"`},
		{"no-rows", "  rows:\n    - {match: {cipher: [AES-256-GCM]}", "  rows: []\n  ignored:\n    - {match: {cipher: [AES-256-GCM]}", "field ignored not found"},
		{"match-type", "{match: {protocol: tls1.3}, score: {cnsa2", "{match: {protocol: {a: b}}, score: {cnsa2", "want a string or a list"},
		{"inspection-predicate", "predicate: hostname_mismatch,", "predicate: nope_a,", `unknown predicate "nope_a"`},
		{"inspection-result", "predicate: hostname_mismatch,         result: M", "predicate: hostname_mismatch,         result: Q", "result must be F, T or M"},
		{"cap-predicate", "predicate: ssl2_or_ssl3_accepted,", "predicate: nope_b,", `unknown predicate "nope_b"`},
		{"cap-override-predicate", "{nist: {predicate: root_is_rsa2048,", "{nist: {predicate: nope_c,", `unknown predicate "nope_c"`},
		{"cap-override-profile", "profile_overrides: {nist: {predicate: root_is_rsa2048,", "profile_overrides: {fips: {predicate: root_is_rsa2048,", `unknown profile "fips"`},
		{"cap-scope", "{id: R1,  scope: endpoint,", "{id: R1,  scope: server,", "scope must be endpoint or certificate"},
		{"cap-effect", `effect: "set:F",  source: [PRG-4, ADV-2],  reason: "SSL 2.0`, `effect: "drop:F",  source: [PRG-4, ADV-2],  reason: "SSL 2.0`, "bad effect"},
		{"cap-effect-grade", `effect: "set:F",  source: [PRG-4, ADV-2],  reason: "SSL 2.0`, `effect: "set:Z",  source: [PRG-4, ADV-2],  reason: "SSL 2.0`, "bad effect"},
		{"cap-reason", `reason: "SSL 2.0 or SSL 3.0 accepted"`, `reason: ""`, "caps/R1: no reason"},
		{"aplus-requirement", "    - tls13_only\n", "    - tls14_only\n", `unknown requirement "tls14_only"`},
		{"aplus-empty", "requires: [grade_is_a_without_caps, leaf_and_every_chain_signature_score_100, chain_trust_determined, nothing_unknown]", "requires: []", "aplus: no requirements"},
		{"cert-only-cap", "caps: [R9, R10, R11, R15]", "caps: [R9, R10, R99, R15]", `unknown cap "R99"`},
		{"baseline-exclude", "exclude_inspection: [CI-SHA1, CI-CHROME-P256]", "exclude_inspection: [CI-NOPE, CI-CHROME-P256]", `unknown rule "CI-NOPE"`},
		{"baseline-caveat", `caveat: "Baseline uses`, `caveat: "" #`, "baseline: caveat is empty"},
		{"baseline-label", `label: "Baseline (SSL Labs 2009r tables, no Changes rules)"`, `label: ""`, "baseline: no label"},
		{"baseline-tables", "  cipher:                         # SSL-T5, by key bits\n    - {match: {bits: 0},        score: 0}\n    - {match: {max_bits: 127},  score: 20}\n    - {match: {max_bits: 255},  score: 80}\n    - {match: {min_bits: 256},  score: 100}\n", "", "tables are required"},
		{"checklist-count", "    - {n: 6, title: \"Mitigation needed\",                                   derive: mitigation,         source: [PRG-6, ADV-6]}\n", "", "want the six advisory actions"},
		{"checklist-order", "{n: 2, title:", "{n: 7, title:", "numbered 1 to 6"},
		{"checklist-derive", "derive: inventory,", "derive: magic,", `unknown derive "magic"`},
		{"checklist-both", "derive: inventory,", "derive: inventory, categories: [x],", "set derive or categories"},
		{"not-yaml", "rating_version:", "rating_version: [", "decode"},
	}
	for _, tc := range cases {
		t.Run("loader/"+tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, 1, strings.Count(doc, tc.old), "test setup: %q must occur once", tc.old)
			_, err := rating.ParseConfig([]byte(strings.Replace(doc, tc.old, tc.new, 1)))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}
