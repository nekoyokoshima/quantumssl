package rating

import (
	"slices"
	"sort"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestConsistency_PredicatesMatchYAML: every rule name in rating.yaml exists in Go, and every
// predicate and requirement in Go is used by rating.yaml (spec/TESTING.md §3).
func TestConsistency_PredicatesMatchYAML(t *testing.T) {
	t.Parallel()
	cfg, err := ParseConfig(embedded)
	require.NoError(t, err)

	used := map[string]bool{}
	for _, r := range cfg.CertInspection {
		used[r.Predicate] = true
	}
	for _, r := range cfg.Caps {
		used[r.Predicate] = true
		for _, o := range r.ProfileOverrides {
			used[o.Predicate] = true
		}
	}
	var unusedPreds []string
	for name := range predicates {
		if !used[name] {
			unusedPreds = append(unusedPreds, name)
		}
	}
	sort.Strings(unusedPreds)
	require.Empty(t, unusedPreds, "predicates defined in Go but not used in rating.yaml")

	usedReq := map[string]bool{}
	for _, n := range slices.Concat(cfg.APlus.Requires, cfg.CertOnly.APlus.Requires) {
		usedReq[n] = true
	}
	var unusedReq []string
	for name := range requirements {
		if !usedReq[name] {
			unusedReq = append(unusedReq, name)
		}
	}
	require.Empty(t, unusedReq, "A+ requirements defined in Go but not used in rating.yaml")

	// The reverse direction (YAML names missing in Go) is enforced by ParseConfig itself.
	ids := make([]string, 0, len(cfg.Caps))
	for _, c := range cfg.Caps {
		ids = append(ids, c.ID)
	}
	require.Equal(t, []string{"R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"}, ids)
}

func TestJoinSentences(t *testing.T) {
	t.Parallel()
	require.Equal(t, "b", joinSentences("", "b"))
	require.Equal(t, "a", joinSentences("a", ""))
	require.Equal(t, "a. b", joinSentences("a.", "b"))
}
