package tlsprobe_test

import (
	"testing"

	"github.com/nekoyokoshima/quantumssl/internal/nettest"
)

// TestMain keeps this package's tests off the network (D-101).
func TestMain(m *testing.M) { nettest.Main(m) }
