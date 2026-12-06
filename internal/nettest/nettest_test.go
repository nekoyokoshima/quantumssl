package nettest_test

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/nettest"
	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

func TestMain(m *testing.M) { nettest.Main(m) }

func TestGuard(t *testing.T) {
	_, err := net.DefaultResolver.LookupHost(context.Background(), "example.com")
	require.Error(t, err, "Go's default resolver is blocked")
	_, err = tlsprobe.DefaultResolver.LookupNetIP(context.Background(), "ip", "example.com")
	assert.True(t, errors.Is(err, nettest.ErrBlocked))
	_, err = ssrf.DefaultResolver.LookupNetIP(context.Background(), "ip", "example.com")
	assert.True(t, errors.Is(err, nettest.ErrBlocked))
	for _, addr := range []string{"8.8.8.8:443", "[2001:4860:4860::8888]:443", "example.com:443", "bad"} {
		_, err := tlsprobe.DefaultDialer.DialContext(context.Background(), "tcp", addr)
		assert.True(t, errors.Is(err, nettest.ErrBlocked), addr)
		_, err = ssrf.DefaultDialer.DialContext(context.Background(), "tcp", addr)
		assert.True(t, errors.Is(err, nettest.ErrBlocked), addr)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	c, err := tlsprobe.DefaultDialer.DialContext(context.Background(), "tcp", ln.Addr().String())
	require.NoError(t, err, "loopback stays reachable (the testenv)")
	_ = c.Close()
	assert.True(t, nettest.Loopback("localhost:1"))
	assert.True(t, nettest.Loopback("[::1]:1"))
	assert.False(t, nettest.Loopback("10.0.0.1:1"))
}
