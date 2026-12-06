package rating_test

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
)

var update = flag.Bool("update", false, "rewrite golden files")

// workedExamples are the rows of spec/pqc-rating-guide.md §7, with the values hand-calculated
// in docs/DECISIONS.md §C. Chains carry an OCSP URL and no 0-RTT (D-017).
func workedExamples() []struct {
	name string
	ep   rating.Endpoint
	want map[rating.Profile]struct {
		score, scoreGrade, grade string
		caps                     []string
	}
} {
	type want = struct {
		score, scoreGrade, grade string
		caps                     []string
	}
	ex1 := rating.Endpoint{
		Protocols:    []string{algo.TLS12, algo.TLS13},
		KeyExchanges: groups("x25519", "secp256r1"),
		Ciphers:      []string{"AES-128-GCM", "AES-256-GCM", "CHACHA20-POLY1305"},
		EarlyData:    algo.No,
		Cert:         chain(rsaKey(2048), rsaKey(2048), rsaKey(4096), sigRSA("SHA-256")),
	}
	ex2 := rating.Endpoint{
		Protocols:    []string{algo.TLS13},
		KeyExchanges: groups("SecP384r1MLKEM1024"),
		Ciphers:      []string{"AES-256-GCM"},
		EarlyData:    algo.No,
		Cert:         chain(rsaKey(3072), rsaKey(3072), rsaKey(3072), sigRSA("SHA-384")),
	}
	ex3 := ex2
	ex3.Cert = chain(mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), sigMLDSA("ML-DSA-87"))
	ex5 := rating.Endpoint{
		Protocols:    []string{algo.TLS13},
		KeyExchanges: groups("X25519MLKEM768", "x25519"),
		Ciphers:      []string{"AES-256-GCM"},
		EarlyData:    algo.No,
		Cert:         chain(ecKey("P-384"), ecKey("P-384"), ecKey("P-384"), sigEC("SHA-384")),
	}
	ex6 := ex1
	ex6.Protocols = []string{algo.SSL3, algo.TLS10, algo.TLS12}
	// Rows 7-10 (Phase 2.5, R15): row 2 with a P-256 CA or leaf (DECISIONS D-083).
	ex7 := ex2
	ex7.Cert = p256InterChain(rating.AnchorPublic, testNow)
	ex8 := ex2
	ex8.Cert = p256InterChain(rating.AnchorPublic, atChrome)
	ex9 := ex2
	ex9.Cert = p256InterChain(rating.AnchorPrivate, atChrome.AddDate(0, 0, 1))
	ex10 := ex2
	ex10.Cert = chain(ecKey("P-256"), rsaKey(3072), rsaKey(3072), sigRSA("SHA-384"))
	ex10.Cert.AnchorKind = rating.AnchorPublic
	return []struct {
		name string
		ep   rating.Endpoint
		want map[rating.Profile]want
	}{
		{"7.1 TLS 1.2+1.3, x25519+P-256, RSA 2048", ex1, map[rating.Profile]want{
			cnsa2: {"62.5", "C", "C", []string{"R6"}},
			nist:  {"75", "B", "B", []string{"R6"}},
		}},
		{"7.2 TLS 1.3, SecP384r1MLKEM1024, RSA 3072", ex2, map[rating.Profile]want{
			cnsa2: {"89", "A", "A", nil},
			nist:  {"92", "A", "A", nil},
		}},
		{"7.3 same, ML-DSA-87 chain", ex3, map[rating.Profile]want{
			cnsa2: {"97", "A", "A", nil},
			nist:  {"100", "A", "A+", nil},
		}},
		{"7.4 CNSA 2.0 TLS profile", perfect(), map[rating.Profile]want{
			cnsa2: {"100", "A", "A+", nil},
			nist:  {"100", "A", "A+", nil},
		}},
		{"7.5 X25519MLKEM768 + x25519, P-384", ex5, map[rating.Profile]want{
			cnsa2: {"80", "A", "A-", []string{"R7", "R8"}},
			nist:  {"86", "A", "A-", []string{"R7"}},
		}},
		{"7.6 SSL 3.0 accepted", ex6, map[rating.Profile]want{
			cnsa2: {"", "", "F", nil},
			nist:  {"", "", "F", nil},
		}},
		{"7.7 row 2, P-256 intermediate, public root, before 15 March 2027", ex7, map[rating.Profile]want{
			cnsa2: {"85", "A", "B", []string{"R9", "R15"}},
			nist:  {"92", "A", "B", []string{"R15"}},
		}},
		{"7.8 same, on 15 March 2027", ex8, map[rating.Profile]want{
			cnsa2: {"85", "A", "T", []string{"R9", "R15"}},
			nist:  {"92", "A", "T", []string{"R15"}},
		}},
		{"7.9 same, private anchor, after 15 March 2027", ex9, map[rating.Profile]want{
			cnsa2: {"85", "A", "B", []string{"R9"}},
			nist:  {"92", "A", "A", nil},
		}},
		{"7.10 row 2, ECDSA P-256 leaf, RSA 3072 CA chain", ex10, map[rating.Profile]want{
			cnsa2: {"85", "A", "B", []string{"R9"}},
			nist:  {"92", "A", "A", nil},
		}},
	}
}

// TestWorkedExamples is the golden test for rating guide §7.
func TestWorkedExamples(t *testing.T) {
	t.Parallel()
	var golden strings.Builder
	for _, ex := range workedExamples() {
		for _, p := range []rating.Profile{cnsa2, nist} {
			res := rate(t, ex.ep, p)
			want := ex.want[p]
			name := fmt.Sprintf("7/%s/%s", p, ex.name)
			t.Run(name, func(t *testing.T) {
				require.Equal(t, want.grade, res.Grade)
				if want.grade == "T" {
					require.Equal(t, "B", res.IfTrustedGrade, "R15 keeps the if-trusted grade at B")
				}
				if want.score != "" {
					require.Equal(t, want.score, res.Score.String())
					require.Equal(t, want.scoreGrade, res.ScoreGrade)
					require.ElementsMatch(t, want.caps, res.CapIDs())
				} else {
					require.Contains(t, res.CapIDs(), "R1")
				}
			})
			fmt.Fprintf(&golden, "%s\n  score %s (%s), caps %v, grade %s (if trusted %s), baseline %s (%s)\n",
				name, res.Score, res.ScoreGrade, res.CapIDs(), res.Grade, res.IfTrustedGrade, res.Baseline.Grade, res.Baseline.Score)
			for _, c := range res.Categories {
				fmt.Fprintf(&golden, "  %-15s %3s (weight %d)\n", c.Name, c.Points(), c.Weight)
			}
		}
	}
	checkGolden(t, "worked_examples", golden.String())
}

func checkGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name+".golden")
	if *update {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(got), 0o600))
	}
	want, err := os.ReadFile(path) // #nosec G304 -- fixed test path
	require.NoError(t, err, "run go test ./internal/rating -update to create %s", path)
	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Fatalf("golden %s mismatch (-want +got):\n%s", name, diff)
	}
}
