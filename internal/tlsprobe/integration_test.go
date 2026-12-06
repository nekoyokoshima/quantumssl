//go:build integration

package tlsprobe_test

import (
	"context"
	"flag"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

// Integration tests against testenv/ (docker compose; SPEC §11, D-073). They never probe
// anything but 127.0.0.1 (spec/TESTING.md §6).
//
//	go test -tags integration ./internal/tlsprobe [-record]
//
// -record rewrites the captured server responses in testdata/captures, which the unit tests
// replay. S5 (SSL 3.0) runs only when the local-only "legacy" compose profile is up.

var record = flag.Bool("record", false, "rewrite testdata/captures from the testenv servers")

const testenvHost = "127.0.0.1"

// keep lists the probes recorded per server (the unit-test fixtures).
var keep = map[string][]string{
	"s1": {"tls13-detect", "tls13-group-11ed", "tls13-group-001d", "tls12-detect", "sslv2"},
	"s2": {"tls13-pref-fwd", "tls13-pref-rev"},
	"s3": {"tls12-detect", "tls12-curve-0017", "fallback-scsv", "tls13-suite-1301"},
	"s4": {"tls10-detect"},
	"s5": {"ssl3-detect", "tls12-enum", "sslv2"},
	"s8": {"tls13-group-0202"},
	"s9": {"tls12-dh-default", "tls12-dh-0100"},
}

type want struct {
	name      string
	port      int
	legacy    bool
	protocols []string
	groups    []string
	pref      string
	curves    []string
	dh        string
	early     algo.Tri
	chain     int
}

var servers = []want{
	{name: "s1", port: 44301, protocols: []string{"tls1.3"}, groups: []string{"SecP384r1MLKEM1024"}, pref: "SecP384r1MLKEM1024", early: algo.No, chain: 2},
	{name: "s2", port: 44302, protocols: []string{"tls1.3"}, groups: []string{"X25519MLKEM768", "x25519"}, pref: "X25519MLKEM768", early: algo.No, chain: 2},
	{name: "s3", port: 44303, protocols: []string{"tls1.2", "tls1.3"}, groups: []string{"secp256r1", "x25519"}, curves: []string{"secp256r1", "x25519"}, early: algo.No, chain: 2},
	{name: "s4", port: 44304, protocols: []string{"tls1.0", "tls1.1", "tls1.2", "tls1.3"}, groups: []string{"SecP384r1MLKEM1024", "secp384r1"}, curves: []string{"secp384r1"}, early: algo.No, chain: 2},
	{name: "s5", port: 44305, legacy: true, protocols: []string{"ssl3", "tls1.0", "tls1.1", "tls1.2"}, curves: []string{"secp256r1"}, early: algo.No, chain: 2},
	{name: "s6", port: 44306, protocols: []string{"tls1.3"}, groups: []string{"SecP384r1MLKEM1024"}, early: algo.No, chain: 2},
	{name: "s7", port: 44307, protocols: []string{"tls1.3"}, groups: []string{"SecP384r1MLKEM1024"}, early: algo.No, chain: 1},
	{name: "s8", port: 44308, protocols: []string{"tls1.3"}, groups: []string{"MLKEM1024"}, pref: "MLKEM1024", early: algo.No, chain: 2},
	{name: "s9", port: 44309, protocols: []string{"tls1.2"}, dh: "rfc5114-2048-256", early: algo.No, chain: 2},
	{name: "s10", port: 44310, protocols: []string{"tls1.3"}, groups: []string{"SecP384r1MLKEM1024"}, early: algo.Yes, chain: 2},
	{name: "s11", port: 44311, protocols: []string{"tls1.3"}, groups: []string{"SecP384r1MLKEM1024"}, early: algo.No, chain: 2},
	{name: "s12", port: 44312, protocols: []string{"tls1.3"}, groups: []string{"SecP384r1MLKEM1024"}, early: algo.No, chain: 2},
	{name: "s13", port: 44313, protocols: []string{"tls1.3"}, groups: []string{"MLKEM1024"}, pref: "MLKEM1024", early: algo.No, chain: 2},
}

// requireLoopback is the guard: integration tests only ever touch the local testenv.
func requireLoopback(t *testing.T, host string) {
	t.Helper()
	ip := net.ParseIP(host)
	require.True(t, ip != nil && ip.IsLoopback(), "integration tests may only probe loopback, not %s", host)
}

func reachable(port int) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(testenvHost, strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func TestTestenv(t *testing.T) {
	requireLoopback(t, testenvHost)
	for _, w := range servers {
		t.Run(w.name, func(t *testing.T) {
			if !reachable(w.port) {
				if w.legacy {
					t.Skip("legacy profile not up (docker compose --profile legacy up -d)")
				}
				t.Fatalf("testenv server %s (port %d) is not up: make testenv-up", w.name, w.port)
			}
			opts := tlsprobe.Options{Rules: rules.MustLoad(), Rate: -1}
			if *record {
				dir := filepath.Join("testdata", "captures", w.name)
				require.NoError(t, os.MkdirAll(dir, 0o750))
				opts.Record = func(name string, data []byte) {
					if slices.Contains(keep[w.name], name) {
						require.NoError(t, os.WriteFile(filepath.Join(dir, name+".bin"), data, 0o600))
					}
				}
			}
			res, err := tlsprobe.Scan(context.Background(), tlsprobe.Target{Host: testenvHost, Port: w.port}, opts)
			require.NoError(t, err)
			var protos, groups, curves []string
			for _, p := range res.Protocols {
				if p.Supported {
					protos = append(protos, p.ID)
				}
			}
			for _, g := range res.Groups {
				groups = append(groups, g.Name)
			}
			for _, c := range res.Curves {
				curves = append(curves, c.Name)
			}
			require.Equal(t, w.protocols, protos)
			require.Equal(t, w.groups, groups)
			require.Equal(t, w.curves, curves)
			if w.pref != "" {
				require.Equal(t, w.pref, res.GroupPreference.Selected)
			}
			if w.dh != "" {
				require.Len(t, res.DH, 1)
				require.Equal(t, w.dh, res.DH[0].Name)
				require.Equal(t, 24, res.DH[0].IKEGroup)
			}
			require.Equal(t, w.early, res.EarlyData, res.EarlyDataNote)
			require.Len(t, res.Chain, w.chain)
			require.LessOrEqual(t, res.Connections, tlsprobe.DefaultMaxConnections)
		})
	}
}
