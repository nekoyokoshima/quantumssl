package report_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// brandTokens reads the colour tokens of brand/tokens.json (the owner's copy of the design
// system).
func brandTokens(t *testing.T) map[string]string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "brand", "tokens.json"))
	require.NoError(t, err)
	var doc struct {
		Color struct {
			Tokens []struct {
				Name  string
				Value map[string]string
			}
		}
	}
	require.NoError(t, json.Unmarshal(b, &doc))
	out := map[string]string{}
	for _, tok := range doc.Color.Tokens {
		out[tok.Name] = tok.Value["light"]
	}
	require.NotEmpty(t, out)
	return out
}

// Plan 3c §10: the reports' colours are the brand tokens, exactly.
func TestBrandColours(t *testing.T) {
	t.Parallel()
	for name, want := range brandTokens(t) {
		assert.Equal(t, want, report.BrandColour(name), name)
	}
	assert.Panics(t, func() { report.BrandColour("red") })
}

// The brand colour table (brand/README.md): every grade and status to its token.
func TestGradeAndStatusTokens(t *testing.T) {
	t.Parallel()
	grades := map[string]string{
		"A+": "grade-a", "A": "grade-a", "A-": "grade-b", "B": "grade-b", "C": "grade-c", "D": "grade-c",
		"E": "grade-f", "F": "grade-f", "T": "grade-t", "M": "grade-t", "": "grade-t",
	}
	for g, want := range grades {
		assert.Equal(t, want, report.GradeToken(g), g)
	}
	statuses := map[rules.Status]string{
		rules.Pass: "grade-a", rules.PQCNonProfile: "grade-b", rules.Interim: "grade-c", rules.Weak: "grade-f",
		rules.Unknown: "grade-t", rules.NotApplicable: "grade-t",
	}
	for s, want := range statuses {
		assert.Equal(t, want, report.StatusToken(s), string(s))
	}
}
