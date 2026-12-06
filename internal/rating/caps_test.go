package rating_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
)

// TestCaps gives each of R1-R14 at least one case where it fires and one just below its
// threshold where it does not (spec/TESTING.md §3). Every case starts from worked example 4
// (the CNSA 2.0 TLS profile, A+) and changes one thing.
func TestCaps(t *testing.T) {
	t.Parallel()
	type tc struct {
		name    string
		profile rating.Profile
		mutate  func(*rating.Endpoint)
		cap     string
		fires   bool
	}
	addProto := func(p string) func(*rating.Endpoint) {
		return func(ep *rating.Endpoint) { ep.Protocols = append(ep.Protocols, p) }
	}
	setProtos := func(ps ...string) func(*rating.Endpoint) {
		return func(ep *rating.Endpoint) { ep.Protocols = ps }
	}
	addKex := func(k algo.KeyExchange) func(*rating.Endpoint) {
		return func(ep *rating.Endpoint) { ep.KeyExchanges = append(ep.KeyExchanges, k) }
	}
	setGroups := func(names ...string) func(*rating.Endpoint) {
		return func(ep *rating.Endpoint) { ep.KeyExchanges = groups(names...) }
	}
	addCipher := func(c string) func(*rating.Endpoint) {
		return func(ep *rating.Endpoint) { ep.Ciphers = append(ep.Ciphers, c) }
	}
	leaf := func(k algo.Key) func(*rating.Endpoint) {
		return func(ep *rating.Endpoint) { ep.Cert.Leaf = k }
	}
	inter := func(k algo.Key) func(*rating.Endpoint) {
		return func(ep *rating.Endpoint) { ep.Cert.Intermediates = []algo.Key{k} }
	}
	rootKey := func(k algo.Key) func(*rating.Endpoint) {
		return func(ep *rating.Endpoint) { ep.Cert.Root = &k }
	}
	kex := func(kind string, bits int) algo.KeyExchange { return algo.KeyExchange{Kind: kind, Bits: bits} }

	cases := []tc{
		{"R1/cnsa2/fires/SSL 3.0", cnsa2, addProto(algo.SSL3), "R1", true},
		{"R1/nist/fires/SSL 2.0", nist, addProto(algo.SSL2), "R1", true},
		{"R1/cnsa2/no-fire/TLS 1.0", cnsa2, addProto(algo.TLS10), "R1", false},

		{"R2/cnsa2/fires/anonymous", cnsa2, addKex(kex(algo.KexAnonymous, 0)), "R2", true},
		{"R2/cnsa2/fires/export key exchange", cnsa2, addKex(kex(algo.KexExport, 512)), "R2", true},
		{"R2/nist/fires/NULL cipher", nist, addCipher("NULL"), "R2", true},
		{"R2/cnsa2/fires/EXPORT cipher", cnsa2, addCipher("EXPORT"), "R2", true},
		{"R2/cnsa2/no-fire/RSA 1024 transport", cnsa2, addKex(kex(algo.KexRSATransport, 1024)), "R2", false},

		{"R3/cnsa2/fires/TLS 1.1", cnsa2, addProto(algo.TLS11), "R3", true},
		{"R3/nist/fires/TLS 1.0", nist, addProto(algo.TLS10), "R3", true},
		{"R3/cnsa2/no-fire/TLS 1.2", cnsa2, addProto(algo.TLS12), "R3", false},

		{"R4/cnsa2/fires/3DES", cnsa2, addCipher("3DES-EDE"), "R4", true},
		{"R4/nist/fires/RC4", nist, addCipher("RC4"), "R4", true},
		{"R4/cnsa2/no-fire/IDEA (also 20, not RC4 or 3DES)", cnsa2, addCipher("IDEA"), "R4", false},

		{"R5/cnsa2/fires/DHE 1024 (row 20)", cnsa2, addKex(kex(algo.KexDHE, 1024)), "R5", true},
		{"R5/nist/fires/brainpool (row 20)", nist, addKex(algo.KeyExchange{Kind: algo.KexGroup, Group: "brainpoolP256r1tls13"}), "R5", true},
		{"R5/cnsa2/no-fire/x25519 (row 40, Q-2)", cnsa2, addKex(algo.KeyExchange{Kind: algo.KexGroup, Group: "x25519"}), "R5", false},
		{"R5/cnsa2/no-fire/DHE 2048 (row 40)", cnsa2, addKex(kex(algo.KexDHE, 2048)), "R5", false},

		{"R6/cnsa2/fires/classical only", cnsa2, setGroups("secp384r1"), "R6", true},
		{"R6/nist/fires/Kyber draft only (counts as classical)", nist, setGroups("X25519Kyber768Draft00"), "R6", true},
		{"R6/cnsa2/no-fire/MLKEM512 only", cnsa2, setGroups("MLKEM512"), "R6", false},

		{"R7/cnsa2/fires/MLKEM1024 + secp384r1", cnsa2, setGroups("MLKEM1024", "secp384r1"), "R7", true},
		{"R7/nist/fires/MLKEM1024 + Kyber draft", nist, setGroups("MLKEM1024", "X25519Kyber768Draft00"), "R7", true},
		{"R7/cnsa2/fires/MLKEM1024 + TLS 1.2 DHE", cnsa2, addKex(kex(algo.KexDHE, 3072)), "R7", true},
		{"R7/cnsa2/no-fire/two PQC groups", cnsa2, setGroups("MLKEM1024", "SecP384r1MLKEM1024"), "R7", false},
		{"R7/cnsa2/no-fire/classical only (R6 instead)", cnsa2, setGroups("secp384r1"), "R7", false},

		{"R8/cnsa2/fires/X25519MLKEM768 only (80)", cnsa2, setGroups("X25519MLKEM768"), "R8", true},
		{"R8/cnsa2/fires/MLKEM512 only (70)", cnsa2, setGroups("MLKEM512"), "R8", true},
		{"R8/cnsa2/no-fire/SecP384r1MLKEM1024 (90)", cnsa2, setGroups("SecP384r1MLKEM1024"), "R8", false},
		{"R8/cnsa2/no-fire/X25519MLKEM768 + MLKEM1024", cnsa2, setGroups("X25519MLKEM768", "MLKEM1024"), "R8", false},
		{"R8/nist/no-fire/X25519MLKEM768 only (100)", nist, setGroups("X25519MLKEM768"), "R8", false},
		{"R8/nist/no-fire/MLKEM512 only (90)", nist, setGroups("MLKEM512"), "R8", false},
		{"R8/cnsa2/no-fire/no PQC (R6 instead)", cnsa2, setGroups("secp384r1"), "R8", false},

		{"R9/cnsa2/fires/leaf ECDSA P-256", cnsa2, leaf(ecKey("P-256")), "R9", true},
		{"R9/cnsa2/fires/intermediate Ed25519", cnsa2, inter(algo.Key{Family: algo.FamilyEd25519}), "R9", true},
		{"R9/cnsa2/fires/leaf DSA", cnsa2, leaf(algo.Key{Family: algo.FamilyDSA, Bits: 3072}), "R9", true},
		{"R9/cnsa2/no-fire/leaf ECDSA P-384", cnsa2, leaf(ecKey("P-384")), "R9", false},
		{"R9/cnsa2/no-fire/leaf RSA 2048", cnsa2, leaf(rsaKey(2048)), "R9", false},
		{"R9/nist/no-fire/leaf ECDSA P-256 (D-013)", nist, leaf(ecKey("P-256")), "R9", false},
		{"R9/nist/no-fire/intermediate Ed25519 (D-013)", nist, inter(algo.Key{Family: algo.FamilyEd25519}), "R9", false},
		{"R9/nist/fires/leaf DSA", nist, leaf(algo.Key{Family: algo.FamilyDSA, Bits: 3072}), "R9", true},
		{"R9/nist/fires/intermediate brainpool", nist, inter(ecKey("brainpoolP256r1")), "R9", true},

		{"R10/cnsa2/fires/root RSA 2048", cnsa2, rootKey(rsaKey(2048)), "R10", true},
		{"R10/cnsa2/fires/root ECDSA P-256 (D-014)", cnsa2, rootKey(ecKey("P-256")), "R10", true},
		{"R10/cnsa2/fires/root Ed25519 (D-014)", cnsa2, rootKey(algo.Key{Family: algo.FamilyEd25519}), "R10", true},
		{"R10/cnsa2/no-fire/root RSA 3072", cnsa2, rootKey(rsaKey(3072)), "R10", false},
		{"R10/cnsa2/no-fire/root P-384", cnsa2, rootKey(ecKey("P-384")), "R10", false},
		{"R10/nist/fires/root RSA 2048", nist, rootKey(rsaKey(2048)), "R10", true},
		{"R10/nist/no-fire/root ECDSA P-256 (D-014 cnsa2 only)", nist, rootKey(ecKey("P-256")), "R10", false},
		{"R10/cnsa2/no-fire/root RSA 1024 (R11 instead)", cnsa2, rootKey(rsaKey(1024)), "R10", false},

		{"R11/cnsa2/fires/root RSA 1024", cnsa2, rootKey(rsaKey(1024)), "R11", true},
		{"R11/nist/fires/root DSA", nist, rootKey(algo.Key{Family: algo.FamilyDSA, Bits: 2048}), "R11", true},
		{"R11/cnsa2/fires/root P-192", cnsa2, rootKey(ecKey("P-192")), "R11", true},
		{"R11/cnsa2/no-fire/root RSA 2048", cnsa2, rootKey(rsaKey(2048)), "R11", false},
		{"R11/cnsa2/no-fire/root P-224", cnsa2, rootKey(ecKey("P-224")), "R11", false},

		{"R12/cnsa2/fires/TLS 1.2 only", cnsa2, setProtos(algo.TLS12), "R12", true},
		{"R12/nist/no-fire/TLS 1.3", nist, setProtos(algo.TLS13), "R12", false},

		{"R13/cnsa2/fires/no CRL DP or OCSP", cnsa2, func(ep *rating.Endpoint) { ep.Cert.HasRevocationURL = false }, "R13", true},
		{"R13/nist/fires/no CRL DP or OCSP", nist, func(ep *rating.Endpoint) { ep.Cert.HasRevocationURL = false }, "R13", true},
		{"R13/cnsa2/no-fire/OCSP URL present", cnsa2, func(ep *rating.Endpoint) {}, "R13", false},

		{"R14/cnsa2/fires/early_data offered", cnsa2, func(ep *rating.Endpoint) { ep.EarlyData = algo.Yes }, "R14", true},
		{"R14/cnsa2/no-fire/early_data not offered", cnsa2, func(ep *rating.Endpoint) { ep.EarlyData = algo.No }, "R14", false},
		{"R14/cnsa2/no-fire/early_data unknown", cnsa2, func(ep *rating.Endpoint) { ep.EarlyData = algo.Unknown }, "R14", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ep := perfect()
			c.mutate(&ep)
			res := rate(t, ep, c.profile)
			if c.fires {
				require.Contains(t, res.CapIDs(), c.cap)
				assert.NotEqual(t, "A+", res.IfTrustedGrade)
				for _, ac := range res.Caps {
					if ac.ID == c.cap {
						assert.NotEmpty(t, ac.Reason)
						assert.NotEmpty(t, ac.Sources, "every applied cap cites its source")
						assert.NotEmpty(t, ac.Evidence)
					}
				}
			} else {
				require.NotContains(t, res.CapIDs(), c.cap)
			}
		})
	}
}

// TestCaps_Effects checks what each effect does to the grade and that the lowest cap wins.
func TestCaps_Effects(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*rating.Endpoint)
		want   string
	}{
		{"effect/cnsa2/set:F (R1)", func(ep *rating.Endpoint) { ep.Protocols = append(ep.Protocols, algo.SSL3) }, "F"},
		{"effect/cnsa2/cap:C (R3)", func(ep *rating.Endpoint) { ep.Protocols = append(ep.Protocols, algo.TLS10) }, "C"},
		{"effect/cnsa2/cap:B (R6)", func(ep *rating.Endpoint) { ep.KeyExchanges = groups("ffdhe4096", "secp384r1") }, "B"},
		{"effect/cnsa2/cap:A- (R13)", func(ep *rating.Endpoint) { ep.Cert.HasRevocationURL = false }, "A-"},
		{"effect/cnsa2/lowest wins (R3 C and R13 A-)", func(ep *rating.Endpoint) {
			ep.Protocols = append(ep.Protocols, algo.TLS11)
			ep.Cert.HasRevocationURL = false
		}, "C"},
		{"effect/cnsa2/cap never raises (R6 on a C)", func(ep *rating.Endpoint) {
			ep.Protocols = []string{algo.TLS12}
			ep.KeyExchanges = groups("x25519")
			ep.Ciphers = []string{"AES-128-GCM"}
			ep.Cert = chain(rsaKey(2048), rsaKey(2048), rsaKey(4096), sigRSA("SHA-256"))
		}, "C"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ep := perfect()
			c.mutate(&ep)
			require.Equal(t, c.want, rate(t, ep, cnsa2).Grade)
		})
	}
}

// TestAPlus checks the A+ rule fires only for the exact profile and not one step below.
func TestAPlus(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		profile rating.Profile
		mutate  func(*rating.Endpoint)
		want    string
		blocker string
	}{
		{"A+/cnsa2/fires/CNSA 2.0 TLS profile", cnsa2, func(*rating.Endpoint) {}, "A+", ""},
		{"A+/nist/fires/X25519MLKEM768 only (100 under nist)", nist, func(ep *rating.Endpoint) { ep.KeyExchanges = groups("X25519MLKEM768") }, "A+", ""},
		{"A+/nist/fires/ML-DSA-65 chain (100 under nist)", nist, func(ep *rating.Endpoint) {
			ep.Cert = chain(mldsa("ML-DSA-65"), mldsa("ML-DSA-65"), mldsa("ML-DSA-65"), sigMLDSA("ML-DSA-65"))
		}, "A+", ""},
		{"A+/cnsa2/no-fire/hybrid group (90)", cnsa2, func(ep *rating.Endpoint) { ep.KeyExchanges = groups("SecP384r1MLKEM1024") }, "A", "a key exchange group other than MLKEM1024 is accepted"},
		{"A+/cnsa2/no-fire/ChaCha20 cipher", cnsa2, func(ep *rating.Endpoint) { ep.Ciphers = []string{"AES-256-GCM", "CHACHA20-POLY1305"} }, "A", "a cipher other than AES-256-GCM is accepted"},
		{"A+/nist/no-fire/AES-256-CBC (100 under nist, but not GCM)", nist, func(ep *rating.Endpoint) { ep.Ciphers = []string{"AES-256-GCM", "AES-256-CBC"} }, "A", "a cipher other than AES-256-GCM is accepted"},
		{"A+/nist/no-fire/TLS 1.2 also accepted", nist, func(ep *rating.Endpoint) {
			ep.Protocols = []string{algo.TLS13, algo.TLS12}
		}, "A", "a TLS version other than 1.3 is accepted"},
		{"A+/cnsa2/no-fire/ML-DSA-65 leaf", cnsa2, func(ep *rating.Endpoint) { ep.Cert.Leaf = mldsa("ML-DSA-65") }, "A", "a key or signature in the chain is not ML-DSA-87"},
		{"A+/cnsa2/no-fire/ML-DSA-65 intermediate signature", cnsa2, func(ep *rating.Endpoint) {
			ep.Cert.Signatures[1].Signature = sigMLDSA("ML-DSA-65")
		}, "A", "a key or signature in the chain is not ML-DSA-87"},
		{"A+/cnsa2/no-fire/early_data unknown (D-038)", cnsa2, func(ep *rating.Endpoint) { ep.EarlyData = algo.Unknown }, "A", "some items could not be checked|Not assessed: whether the server offers 0-RTT (early data)."},
		{"A+/cnsa2/no-fire/unrecognised extra group", cnsa2, func(ep *rating.Endpoint) {
			ep.KeyExchanges = append(ep.KeyExchanges, algo.KeyExchange{Kind: algo.KexGroup, Group: "FrodoKEM"})
		}, "A", "some items could not be checked|Not assessed: key exchange FrodoKEM is not recognised"},
		{"A+/cnsa2/no-fire/chain trust unknown", cnsa2, func(ep *rating.Endpoint) { ep.Cert.Trust = rating.Unverifiable; ep.Cert.TrustDetail = "x" }, "A", "the chain's trust could not be determined"},
		{"A+/cnsa2/fires/untrusted chain keeps A+ as its if-trusted grade", cnsa2, func(ep *rating.Endpoint) { ep.Cert.Trust = rating.Untrusted }, "A+", ""},
		{"A+/cnsa2/no-fire/no chain signatures", cnsa2, func(ep *rating.Endpoint) { ep.Cert.Signatures = nil }, "A", "a key or signature in the chain is not ML-DSA-87"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ep := perfect()
			c.mutate(&ep)
			res := rate(t, ep, c.profile)
			require.Equal(t, c.want, res.IfTrustedGrade)
			require.Equal(t, c.want == "A+", res.APlus)
			// The A+ line names the failed requirement with its fixed phrase (G68); what could not
			// be determined is in the notes ("blocker|note").
			if c.blocker != "" {
				blocker, note, _ := strings.Cut(c.blocker, "|")
				assert.Contains(t, res.APlusBlockers, blocker)
				if note != "" {
					assert.Contains(t, strings.Join(res.Notes, "\n"), note)
				}
			}
		})
	}
}
