package ssrf

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParseHost: every form the review brief lists (plan §11 G8). Accepted names come back
// lowercase without the trailing dot; nothing else is normalised.
func TestParseHost(t *testing.T) {
	t.Parallel()
	ok := []struct{ in, name, addr string }{
		{"example.com", "example.com", ""},
		{"EXAMPLE.COM", "example.com", ""},
		{"Example.Com.", "example.com", ""},
		{"LOCALHOST.", "localhost", ""}, // parsed; refused later as a blocked name
		{"xn--bcher-kva.example", "xn--bcher-kva.example", ""},
		{"_srv.example.com", "_srv.example.com", ""},
		{"a-b.example.com", "a-b.example.com", ""},
		{"1.example.com", "1.example.com", ""},
		{"example.com1", "example.com1", ""}, // last label not a number
		{"0x7g.example", "0x7g.example", ""},
		{strings.Repeat("a", 63) + ".example", strings.Repeat("a", 63) + ".example", ""},
		{"192.0.2.1", "", "192.0.2.1"},
		{"8.8.8.8", "", "8.8.8.8"},
		{"2001:db8::1", "", "2001:db8::1"},
		{"[2001:db8::1]", "", "2001:db8::1"},
		{"2001:DB8::1", "", "2001:db8::1"},
		{"::ffff:127.0.0.1", "", "127.0.0.1"}, // IPv4-mapped is unmapped, then classified
		{"::ffff:7f00:1", "", "127.0.0.1"},
		{"[::ffff:7f00:1]", "", "127.0.0.1"},
		{"::127.0.0.1", "", "::7f00:1"}, // IPv4-compatible stays IPv6 (blocked by the tables)
		{"64:ff9b::7f00:1", "", "64:ff9b::7f00:1"},
	}
	for _, c := range ok {
		h, err := ParseHost(c.in)
		require.NoError(t, err, c.in)
		assert.Equal(t, c.name, h.Name, c.in)
		if c.addr != "" {
			assert.True(t, h.IsIP(), c.in)
			assert.Equal(t, c.addr, h.Addr.String(), c.in)
			assert.Equal(t, c.addr, h.String(), c.in)
		} else {
			assert.False(t, h.IsIP(), c.in)
			assert.Equal(t, c.name, h.String(), c.in)
		}
	}

	long := strings.Repeat("a.", 126) + "ab" // 254 characters
	bad := []string{
		// non-canonical IPv4: decimal, octal, hex, short, leading zeros, mixed
		"2130706433", "017700000001", "0177.0.0.1", "0x7f.0.0.1", "0x7f000001", "0X7F000001",
		"127.1", "10.1.1", "127.0.1", "0177.1", "0x7f.1", "127.0.0.01", "010.0.0.1", "1.2.3.4.5",
		"127.0.0.1.", "8.8.8.8.", "1.2.3.0x4", "0x7f.0x0.0x0.0x1", "example.123", "example.0x1f",
		// zones and encodings
		"fe80::1%eth0", "fe80::1%25eth0", "[fe80::1%eth0]", "%31%32%37.0.0.1", "ex%61mple.com",
		// scheme, user info, path, port
		"http://example.com", "https://example.com/", "//example.com", "user@example.com",
		"user:pass@example.com", "example.com/path", "example.com?q", "example.com#f", "example.com\\x",
		"example.com:443", "127.0.0.1:443", "[::1]:443", "[2001:db8::1", "2001:db8::1]", "[192.0.2.1]",
		"[example.com]", "example.com:",
		// labels and lengths
		"", ".", "..", "a..b", ".example.com", "example.com..", "-a.example", "a-.example",
		strings.Repeat("a", 64) + ".example", long, long + ".",
		"exa mple.com", " example.com", "example.com ", "exa\tmple.com", "exa\x00mple.com",
		"bücher.example", "例え.jp", "exam\u200bple.com", "*.example.com", "exa$mple.com",
	}
	for _, in := range bad {
		_, err := ParseHost(in)
		require.Error(t, err, "%q", in)
		var r *RefusedError
		require.ErrorAs(t, err, &r, in)
		assert.Equal(t, ReasonInvalidHost, r.Reason, in)
		assert.NotContains(t, err.Error(), "127.0.0.1", in)
	}
	_, err := ParseHost(strings.Repeat("a", 300))
	assert.ErrorContains(t, err, "too long")
}

func TestEndsInNumber(t *testing.T) {
	t.Parallel()
	for l, want := range map[string]bool{
		"": false, "1": true, "0123": true, "0x": true, "0x1f": true, "0xg": false, "1a": false, "com": false,
	} {
		assert.Equal(t, want, endsInNumber(l), l)
	}
}
