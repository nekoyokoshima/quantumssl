package rating_test

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
)

// RATING_GUIDE.md is what /about links to. It must describe the rating version of rating.yaml, so a
// change of the rules fails here until the guide has been read again, and its table of rules must have
// every cap with its effect.
func TestPublicRatingGuide(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../RATING_GUIDE.md")
	require.NoError(t, err)
	guide := string(b)
	e, err := rating.Default()
	require.NoError(t, err)

	versions := regexp.MustCompile(`rating version ([0-9.]+[0-9])`).FindAllStringSubmatch(guide, -1)
	require.Len(t, versions, 1, "the guide names its version once")
	assert.Equal(t, e.Config().Version, versions[0][1], "update RATING_GUIDE.md for this rating version, then its number")

	effects := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^\| (R\d+) \|.*\| ([^|]+) \| [^|]+ \|$`).FindAllStringSubmatch(guide, -1) {
		effects[m[1]] = m[2]
	}
	for _, c := range e.Config().Caps {
		want := strings.TrimPrefix(c.Effect, "set:")
		if g, ok := strings.CutPrefix(c.Effect, "cap:"); ok {
			want = g + " at most"
		}
		assert.True(t, strings.HasPrefix(effects[c.ID], want), "%s: the guide says %q, rating.yaml %q", c.ID, effects[c.ID], c.Effect)
		delete(effects, c.ID)
	}
	assert.Empty(t, effects, "rules that rating.yaml does not have")
}
