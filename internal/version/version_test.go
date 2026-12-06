package version_test

import (
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/nekoyokoshima/quantumssl/internal/version"
)

func TestGet(t *testing.T) {
	t.Parallel()
	i := version.Get()
	assert.Equal(t, version.Version, i.Version)
	assert.Equal(t, version.Commit, i.Commit)
	assert.Equal(t, version.Date, i.Date)
	assert.Equal(t, runtime.Version(), i.GoVersion)
}
