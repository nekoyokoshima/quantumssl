package tlsprobe

import (
	"slices"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// legacyCurves are the elliptic curves a TLS 1.2 (or earlier) ECDHE probe offers, with their
// IANA names (TLS Supported Groups registry, retrieved 2026-12-04, D-001). Curves that
// rules.yaml classifies as a TLS group keep that classification; every other one is an
// "other curve" (rating guide §3.3, R5).
var legacyCurves = []struct {
	Code uint16
	Name string
}{
	{1, "sect163k1"}, {2, "sect163r1"}, {3, "sect163r2"}, {4, "sect193r1"}, {5, "sect193r2"},
	{6, "sect233k1"}, {7, "sect233r1"}, {8, "sect239k1"}, {9, "sect283k1"}, {10, "sect283r1"},
	{11, "sect409k1"}, {12, "sect409r1"}, {13, "sect571k1"}, {14, "sect571r1"}, {15, "secp160k1"},
	{16, "secp160r1"}, {17, "secp160r2"}, {18, "secp192k1"}, {19, "secp192r1"}, {20, "secp224k1"},
	{21, "secp224r1"}, {22, "secp256k1"}, {23, "secp256r1"}, {24, "secp384r1"}, {25, "secp521r1"},
	{26, "brainpoolP256r1"}, {27, "brainpoolP384r1"}, {28, "brainpoolP512r1"}, {29, "x25519"}, {30, "x448"},
}

// ffdheGroups are the RFC 7919 named groups, offered with DHE suites.
var ffdheGroups = []uint16{0x0100, 0x0101, 0x0102, 0x0103, 0x0104}

func legacyCurveName(code uint16) string {
	for _, c := range legacyCurves {
		if c.Code == code {
			return c.Name
		}
	}
	return ""
}

// Protocol is one protocol version and whether the server accepts it.
type Protocol struct {
	ID        string `json:"id"`
	Supported bool   `json:"supported"`
}

// Group is an accepted named group.
type Group struct {
	Code uint16 `json:"code"`
	Name string `json:"name"`
	// Via says how acceptance was seen: "hrr" (HelloRetryRequest to an empty key_share),
	// "server_key_exchange" (TLS 1.2), or "handshake" (crypto/tls fallback, SPEC §8.1).
	Via string `json:"via"`
	// Recognised is false for TLS 1.2 curves that rules.yaml does not list ("other curve").
	Recognised bool `json:"recognised"`
}

// GroupPreference is the group a client offering every accepted group gets (SPEC §8.1).
type GroupPreference struct {
	Selected string `json:"selected"`
	// Order is "server" when the server picks the same group whatever the client's order,
	// "client" when it follows the client's order, "n/a" with a single accepted group.
	Order string `json:"order"`
}

// SuiteInfo is one accepted cipher suite.
type SuiteInfo struct {
	Code   uint16 `json:"code"`
	Name   string `json:"name"`
	Kex    string `json:"kex"`
	Cipher string `json:"cipher"`
}

// ProtocolSuites lists the suites accepted for one protocol.
type ProtocolSuites struct {
	Protocol string      `json:"protocol"`
	Suites   []SuiteInfo `json:"suites"`
}

// DHParams is a finite-field DH group seen in a ServerKeyExchange.
type DHParams struct {
	Bits int `json:"bits"`
	// Name is the known group (ffdhe2048, rfc5114-2048-256) or empty for server-specific params.
	Name string `json:"name,omitempty"`
	// Kind is "dhe" (size only), "group" (RFC 7919 named group) or "dhe_fixed_subgroup" (RFC 5114).
	Kind     string `json:"kind"`
	IKEGroup int    `json:"ike_group,omitempty"`
}

// Extras are recorded for the report; they do not affect the PQC grade or the baseline
// (DECISIONS D-032). Values: "yes", "no", "unknown", "n/a".
type Extras struct {
	SecureRenegotiation string `json:"secure_renegotiation"`
	FallbackSCSV        string `json:"fallback_scsv"`
	Compression         string `json:"compression"`
}

// Result is everything a TLS scan observed.
type Result struct {
	Target   string `json:"target"`
	Address  string `json:"address"`
	SNI      string `json:"sni,omitempty"`
	StartTLS string `json:"starttls,omitempty"`

	Protocols       []Protocol       `json:"protocols"`
	Groups          []Group          `json:"tls13_groups,omitempty"`
	GroupPreference *GroupPreference `json:"tls13_group_preference,omitempty"`
	Suites          []ProtocolSuites `json:"cipher_suites"`
	Curves          []Group          `json:"tls12_curves,omitempty"`
	DH              []DHParams       `json:"tls12_dh,omitempty"`
	// RSAKeyTransportBits is the RSA modulus size used for RSA key transport suites.
	RSAKeyTransportBits int `json:"rsa_key_transport_bits,omitempty"`
	// StaticECDHCurve is the certificate's curve when static ECDH suites are accepted.
	StaticECDHCurve string   `json:"static_ecdh_curve,omitempty"`
	StaticDH        bool     `json:"static_dh,omitempty"`
	SSLv2Ciphers    []string `json:"sslv2_ciphers,omitempty"`
	Extras          Extras   `json:"extras"`

	EarlyData     algo.Tri `json:"early_data"`
	EarlyDataNote string   `json:"early_data_note,omitempty"`

	// Chain is the server's certificate chain (DER, as sent): the first chain collected
	// (Chains[0]). It is assessed in internal/certs.
	Chain       [][]byte `json:"-"`
	ChainSource string   `json:"chain_source,omitempty"`
	// Chains are every distinct client view of the server's certificate (D-070, D-085): the
	// chain an ML-DSA-only client gets, the chain Chrome gets, and Chrome's classical schemes.
	Chains []CollectedChain `json:"chains,omitempty"`
	// browserTried is set when the Chrome signature_algorithms probe ran (TLS 1.3 servers).
	browserTried bool

	Connections int      `json:"connections"`
	Notes       []string `json:"notes,omitempty"`
}

// Supported reports whether a protocol (rules.yaml ID) was accepted.
func (r *Result) Supported(id string) bool {
	for _, p := range r.Protocols {
		if p.ID == id {
			return p.Supported
		}
	}
	return false
}

// ChainCollected reports whether a certificate chain was obtained (D-068).
func (r *Result) ChainCollected() bool { return len(r.Chain) > 0 }

// Chain kinds: which client gets the chain (D-070, D-085).
const (
	// ChainMLDSA: signature_algorithms = ML-DSA-87, -65, -44 only (a CNSA 2.0 client).
	ChainMLDSA = "ml-dsa"
	// ChainBrowser: Chrome's signature_algorithms (tls_clients.yaml "chrome").
	ChainBrowser = "browser"
	// ChainClassical: Chrome's list without ML-DSA; probed only when the server has an
	// ML-DSA chain, to find its classical one. Reported, graded only as a fallback.
	ChainClassical = "classical"
	// ChainAny: every scheme (DefaultSignatureSchemes), the crypto/tls fallback, or the TLS 1.2
	// cleartext chain: used when neither the ML-DSA nor the Chrome probe completed.
	ChainAny = "any"
)

// CollectedChain is one chain and the client view it came from.
type CollectedChain struct {
	Kind   string   `json:"kind"`
	Source string   `json:"source"`
	Chain  [][]byte `json:"-"`
	// SameAs names an earlier kind whose chain is identical.
	SameAs string `json:"same_as,omitempty"`
}

// ChainFor picks the chain a profile is graded on (D-070 as approved, D-085): cnsa2 grades the
// ML-DSA chain, else Chrome's; nist grades Chrome's chain, else the ML-DSA chain (with a note
// that a default browser could not complete a handshake); then the classical or any chain.
func (r *Result) ChainFor(profile rules.Profile) (CollectedChain, string, bool) {
	order := []string{ChainBrowser, ChainMLDSA, ChainClassical, ChainAny}
	if profile == rules.CNSA2 {
		order = []string{ChainMLDSA, ChainBrowser, ChainClassical, ChainAny}
	}
	for _, k := range order {
		for _, c := range r.Chains {
			if c.Kind != k {
				continue
			}
			note := ""
			if profile == rules.NIST && k != ChainBrowser && r.browserTried {
				note = "A client offering Chrome's signature_algorithms could not complete a TLS 1.3 handshake: default browsers may not be able to connect. Graded on the " + k + " chain."
			}
			return c, note, true
		}
	}
	return CollectedChain{}, "", false
}

// addChain records a collected chain, marking it as the same as an earlier one if identical.
func (r *Result) addChain(kind, source string, chain [][]byte) {
	cc := CollectedChain{Kind: kind, Source: source, Chain: chain}
	for _, prev := range r.Chains {
		if slices.EqualFunc(prev.Chain, chain, func(a, b []byte) bool { return string(a) == string(b) }) {
			cc.SameAs = prev.Kind
			break
		}
	}
	r.Chains = append(r.Chains, cc)
	if len(r.Chain) == 0 {
		r.Chain, r.ChainSource = chain, source
	}
}

// KeyExchanges lists every accepted key exchange across protocols (rating guide §3.3:
// "TLS 1.2 key exchange counts as a group"; D-072).
func (r *Result) KeyExchanges(rl *rules.Rules) []algo.KeyExchange {
	var out []algo.KeyExchange
	add := func(k algo.KeyExchange) {
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	for _, g := range r.Groups {
		add(algo.KeyExchange{Kind: algo.KexGroup, Group: g.Name})
	}
	for _, c := range r.Curves {
		if _, ok := rl.Group(c.Name); ok && c.Recognised {
			add(algo.KeyExchange{Kind: algo.KexGroup, Group: c.Name})
		} else {
			add(algo.KeyExchange{Kind: algo.KexECDHEOtherCurve})
		}
	}
	for _, d := range r.DH {
		switch d.Kind {
		case "group":
			add(algo.KeyExchange{Kind: algo.KexGroup, Group: d.Name})
		case "dhe_fixed_subgroup":
			add(algo.KeyExchange{Kind: algo.KexDHEFixedSubgroup, Bits: d.Bits})
		default:
			add(algo.KeyExchange{Kind: algo.KexDHE, Bits: d.Bits})
		}
	}
	for _, ps := range r.Suites {
		for _, s := range ps.Suites {
			switch s.Kex {
			case rules.SuiteKexRSA:
				if r.RSAKeyTransportBits > 0 {
					add(algo.KeyExchange{Kind: algo.KexRSATransport, Bits: r.RSAKeyTransportBits})
				}
			case rules.SuiteKexDHAnon, rules.SuiteKexECDHAnon:
				add(algo.KeyExchange{Kind: algo.KexAnonymous})
			case rules.SuiteKexRSAExport, rules.SuiteKexDHEExport, rules.SuiteKexDHExport, rules.SuiteKexDHAnonExport:
				add(algo.KeyExchange{Kind: algo.KexExport})
			case rules.SuiteKexNull:
				add(algo.KeyExchange{Kind: algo.KexNull})
			case rules.SuiteKexECDH:
				if r.StaticECDHCurve != "" {
					add(algo.KeyExchange{Kind: algo.KexGroup, Group: r.StaticECDHCurve})
				}
			}
		}
	}
	return out
}

// Ciphers lists every accepted bulk cipher across protocols.
func (r *Result) Ciphers() []string {
	var out []string
	for _, ps := range r.Suites {
		for _, s := range ps.Suites {
			if !slices.Contains(out, s.Cipher) {
				out = append(out, s.Cipher)
			}
		}
	}
	for _, c := range r.SSLv2Ciphers {
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}

// Endpoint builds the rating input from the scan and the certificate evidence.
func (r *Result) Endpoint(rl *rules.Rules, cert rating.CertEvidence) rating.Endpoint {
	ep := rating.Endpoint{
		KeyExchanges: r.KeyExchanges(rl),
		Ciphers:      r.Ciphers(),
		EarlyData:    r.EarlyData,
		Cert:         cert,
	}
	for _, p := range r.Protocols {
		if p.Supported {
			ep.Protocols = append(ep.Protocols, p.ID)
		}
	}
	return ep
}
