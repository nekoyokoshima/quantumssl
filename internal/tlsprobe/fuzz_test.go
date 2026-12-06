package tlsprobe

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// Fuzz targets for every parser of server input (spec/TESTING.md §5). Seeds are the responses
// recorded from the testenv servers. A target passes when the parser never panics or hangs and
// what it returns respects the limits.
//
//	go test -run='^$' -fuzz='^FuzzParseServerHello$' -fuzztime=30s ./internal/tlsprobe

func captureSeeds(f *testing.F) [][]byte {
	f.Helper()
	files, _ := filepath.Glob(filepath.Join("testdata", "captures", "*", "*.bin"))
	var out [][]byte
	for _, name := range files {
		b, err := os.ReadFile(name) // #nosec G304 -- fixed test path
		if err == nil {
			out = append(out, b)
		}
	}
	return out
}

// handshakeBodies extracts handshake message bodies of one type from the captures.
func handshakeBodies(f *testing.F, typ uint8) [][]byte {
	f.Helper()
	var out [][]byte
	for _, c := range captureSeeds(f) {
		hr := readerOf(c)
		for {
			t, body, err := hr.next()
			if err != nil {
				break
			}
			if t == typ {
				out = append(out, body)
			}
		}
	}
	return out
}

func FuzzParseServerHello(f *testing.F) {
	for _, b := range handshakeBodies(f, typeServerHello) {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		sh, err := ParseServerHello(b)
		if err == nil && (len(sh.Random) != 32 || len(sh.SessionID) > 32) {
			t.Fatalf("accepted a malformed ServerHello: %+v", sh)
		}
	})
}

func FuzzParseHelloRetryRequest(f *testing.F) {
	for _, b := range handshakeBodies(f, typeServerHello) {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		sh, err := ParseHelloRetryRequest(b)
		if err == nil && (!sh.HRR || sh.Version != VersionTLS13 || len(sh.KeyShare) != 0) {
			t.Fatalf("accepted a non-HRR: %+v", sh)
		}
	})
}

func FuzzParseServerKeyExchange(f *testing.F) {
	for _, b := range handshakeBodies(f, typeServerKeyExchange) {
		f.Add(b, uint8(0))
		f.Add(b, uint8(1))
	}
	kinds := []string{"ecdhe", "dhe", "rsa_export", "ecdh_anon", "dh_anon", "rsa"}
	f.Fuzz(func(t *testing.T, b []byte, k uint8) {
		_, _ = ParseServerKeyExchange(b, kinds[int(k)%len(kinds)])
	})
}

func FuzzParseAlert(f *testing.F) {
	f.Add([]byte{2, 40})
	f.Add([]byte{1, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		a, err := ParseAlert(b)
		if err == nil && (len(b) != 2 || a.Error() == "") {
			t.Fatal("bad alert accepted")
		}
	})
}

func FuzzParseSSLv2ServerHello(f *testing.F) {
	f.Add([]byte{4, 0, 1, 0, 2, 0, 1, 0, 3, 0, 16, 0x30, 1, 0, 0x80})
	f.Fuzz(func(t *testing.T, b []byte) {
		sh, err := ParseSSLv2ServerHello(b)
		if err == nil && len(sh.CipherSpecs)*3 > len(b) {
			t.Fatal("more cipher specs than bytes")
		}
		_, _ = readSSLv2Record(&recordReader{r: bytes.NewReader(b)})
	})
}

func FuzzParseCertificateMsg(f *testing.F) {
	for _, b := range handshakeBodies(f, typeCertificate) {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if certs, err := ParseCertificateMsg(b); err == nil && len(certs) > maxChainCerts {
			t.Fatal("too many certificates")
		}
		if certs, err := ParseCertificate13(b); err == nil && len(certs) > maxChainCerts {
			t.Fatal("too many certificates")
		}
	})
}

// FuzzReadServerFlight covers record reassembly and the whole first-flight reader.
func FuzzReadServerFlight(f *testing.F) {
	for _, c := range captureSeeds(f) {
		f.Add(c)
	}
	rl := rules.MustLoad()
	f.Fuzz(func(t *testing.T, b []byte) {
		r := readServerFlight(readerOf(b), true, rl)
		if r.accepted() && r.SH == nil {
			t.Fatal("accepted without a ServerHello")
		}
	})
}

func FuzzParseTickets(f *testing.F) {
	f.Add(ticketMsg(16384, true))
	f.Add(ticketMsg(0, false))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, _ = splitTickets(b)
	})
}

func FuzzParseLDAPExtendedResponse(f *testing.F) {
	f.Add([]byte{0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = parseLDAPExtendedResponse(b)
	})
}
