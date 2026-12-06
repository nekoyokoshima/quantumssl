package tlsprobe

import (
	"bytes"
	"encoding/hex"
	"errors"
	"flag"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/cryptobyte"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

var update = flag.Bool("update", false, "rewrite golden files")

func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name+".golden")
	text := hex.Dump(got)
	if *update {
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(text), 0o600))
	}
	want, err := os.ReadFile(path) // #nosec G304 -- fixed test path
	require.NoError(t, err, "run go test ./internal/tlsprobe -update to create %s", path)
	require.Equal(t, string(want), text)
}

// fixed returns deterministic "random" bytes for golden ClientHellos.
func fixed(n int, b byte) []byte { return bytes.Repeat([]byte{b}, n) }

// TestClientHello_Golden pins the exact bytes of the three hello shapes the probe sends.
func TestClientHello_Golden(t *testing.T) {
	t.Parallel()
	tls13 := &ClientHello{
		Version: VersionTLS12, RecordVersion: VersionTLS10, Random: fixed(32, 0xAA), SessionID: fixed(32, 0xBB),
		Suites: []uint16{0x1302, 0x1301}, ServerName: "example.test", Groups: []uint16{0x0202, 0x11ED}, KeyShare: true,
		SupportedVersions: []uint16{VersionTLS13}, SigAlgs: []uint16{0x0906, 0x0804}, Pad: true,
	}
	legacy := &ClientHello{
		Version: VersionTLS12, RecordVersion: VersionTLS10, Random: fixed(32, 0xCC),
		Suites: []uint16{0xC030, 0x009F, 0x0035}, Compression: []uint8{1, 0}, Groups: []uint16{0x0017, 0x0100},
		Legacy: true, SigAlgs: []uint16{0x0401},
	}
	share := &ClientHello{Version: VersionTLS12, Random: fixed(32, 0xDD), Suites: []uint16{0x1302}, Groups: []uint16{0x001D},
		KeyShare: true, Shares: []KeyShareEntry{{Group: 0x001D, Data: fixed(32, 0x11)}}, SupportedVersions: []uint16{VersionTLS13}}
	checkGolden(t, "clienthello_tls13", tls13.Record())
	checkGolden(t, "clienthello_legacy", legacy.Record())
	checkGolden(t, "clienthello_keyshare", share.Record())
	checkGolden(t, "clienthello_sslv2", sslv2ClientHelloRecord([16]byte(fixed(16, 0xEE))))
	require.GreaterOrEqual(t, len(tls13.Marshal()), 512, "padding (RFC 7685)")
	// SSL 3.0 uses record version 0x0300; a missing random is zero-filled.
	ssl3 := (&ClientHello{Version: VersionSSL3, RecordVersion: VersionSSL3, Suites: []uint16{0x000A}}).Record()
	require.Equal(t, []byte{recordHandshake, 3, 0}, ssl3[:3])
	require.Equal(t, []byte{recordHandshake, 3, 1}, (&ClientHello{}).Record()[:3])
	// The ClientHello round-trips through the test parser used by the simulated server.
	ci, err := parseClientHelloRecord(tls13.Record())
	require.NoError(t, err)
	require.Equal(t, []uint16{0x0202, 0x11ED}, ci.groups)
	require.True(t, ci.keyShare)
	require.Zero(t, ci.shares)
}

func TestProtocolID(t *testing.T) {
	t.Parallel()
	for v, id := range map[uint16]string{VersionSSL2: "ssl2", VersionSSL3: "ssl3", VersionTLS10: "tls1.0", VersionTLS11: "tls1.1", VersionTLS12: "tls1.2", VersionTLS13: "tls1.3", 0x7f1c: ""} {
		require.Equal(t, id, ProtocolID(v))
	}
}

func TestParseAlert(t *testing.T) {
	t.Parallel()
	a, err := ParseAlert([]byte{2, 40})
	require.NoError(t, err)
	require.Equal(t, "server sent handshake_failure", a.Error())
	a, _ = ParseAlert([]byte{2, 199})
	require.Equal(t, "server sent alert 199", a.Error())
	_, err = ParseAlert([]byte{2})
	require.Error(t, err)
	_, err = ParseAlert([]byte{3, 40})
	require.Error(t, err)
}

func readerOf(b []byte) *handshakeReader {
	return &handshakeReader{rr: &recordReader{r: bytes.NewReader(b)}}
}

func TestRecordAndHandshakeReader(t *testing.T) {
	t.Parallel()
	// A handshake message split across two records, then a second one in the same record.
	msg1 := handshakeMsg(typeServerHello, []byte{1, 2, 3, 4, 5})
	msg2 := handshakeMsg(typeServerHelloDone, nil)
	stream := append(record(recordHandshake, msg1[:3]), record(recordHandshake, append(msg1[3:], msg2...))...)
	hr := readerOf(stream)
	typ, body, err := hr.next()
	require.NoError(t, err)
	require.Equal(t, typeServerHello, typ)
	require.Equal(t, []byte{1, 2, 3, 4, 5}, body)
	typ, _, err = hr.next()
	require.NoError(t, err)
	require.Equal(t, typeServerHelloDone, typ)
	_, _, err = hr.next()
	require.ErrorIs(t, err, io.EOF)

	cases := map[string][]byte{
		"alert":             alertRecord(AlertProtocolVersion),
		"bad alert":         record(recordAlert, []byte{9, 9}),
		"not tls":           []byte("HTTP/1.1 400 Bad Request\r\n"),
		"empty record":      {recordHandshake, 3, 3, 0, 0},
		"huge record":       {recordHandshake, 3, 3, 0xff, 0xff},
		"truncated":         {recordHandshake, 3, 3, 0, 10, 1},
		"app data":          record(recordApplicationData, []byte{1}),
		"huge message":      record(recordHandshake, []byte{2, 0xff, 0xff, 0xff}),
		"truncated message": record(recordHandshake, []byte{2, 0, 0, 9, 1}),
	}
	for name, in := range cases {
		_, _, err := readerOf(in).next()
		require.Error(t, err, name)
		if name == "alert" {
			var a *Alert
			require.True(t, errors.As(err, &a))
			require.Equal(t, AlertProtocolVersion, a.Description)
		}
	}
	// Read limit.
	rr := &recordReader{r: bytes.NewReader(make([]byte, 10)), total: maxConnRead - 2}
	_, _, err = rr.next()
	require.ErrorIs(t, err, errTooLarge)
}

func shBody(t *testing.T, random []byte, exts func(*cryptobyte.Builder)) []byte {
	t.Helper()
	msg := serverHello(0, VersionTLS12, random, 0x1302, 0, exts)
	return msg[4:]
}

func TestParseServerHello(t *testing.T) {
	t.Parallel()
	hrr := shBody(t, helloRetryRandom, func(b *cryptobyte.Builder) {
		b.AddUint16(extSupportedVersions)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(VersionTLS13) })
		b.AddUint16(extKeyShare)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(0x0202) })
	})
	sh, err := ParseHelloRetryRequest(hrr)
	require.NoError(t, err)
	require.True(t, sh.HRR)
	require.Equal(t, uint16(0x0202), sh.Group)
	require.Equal(t, VersionTLS13, sh.Version)

	full := shBody(t, fixed(32, 1), func(b *cryptobyte.Builder) {
		b.AddUint16(extSupportedVersions)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(VersionTLS13) })
		b.AddUint16(extKeyShare)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(0x001D)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(fixed(32, 9)) })
		})
		b.AddUint16(extRenegotiationInfo)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
	})
	sh, err = ParseServerHello(full)
	require.NoError(t, err)
	require.False(t, sh.HRR)
	require.Equal(t, fixed(32, 9), sh.KeyShare)
	require.True(t, sh.SecureRenegotiation)
	_, err = ParseHelloRetryRequest(full)
	require.ErrorContains(t, err, "not a HelloRetryRequest")

	noExt := shBody(t, fixed(32, 1), nil)
	sh, err = ParseServerHello(noExt)
	require.NoError(t, err)
	require.Equal(t, VersionTLS12, sh.Version)

	ext := func(typ uint16, data []byte) []byte {
		return shBody(t, fixed(32, 1), func(b *cryptobyte.Builder) {
			b.AddUint16(typ)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(data) })
		})
	}
	hrrWithShare := shBody(t, helloRetryRandom, func(b *cryptobyte.Builder) {
		b.AddUint16(extKeyShare)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte{0, 0x1d, 0, 1, 9}) })
	})
	hrr12 := shBody(t, helloRetryRandom, nil)
	dup := shBody(t, fixed(32, 1), func(b *cryptobyte.Builder) {
		b.AddUint16(extRenegotiationInfo)
		b.AddUint16(0)
		b.AddUint16(extRenegotiationInfo)
		b.AddUint16(0)
	})
	bad := map[string][]byte{
		"short":           {3, 3},
		"long session id": append(append([]byte{3, 3}, fixed(32, 1)...), 33),
		"trailing":        append(noExt, 0),
		"bad ext":         append(append(noExt[:len(noExt):len(noExt)], 0, 4), 0, 1),
		"versions":        ext(extSupportedVersions, []byte{3}),
		"key share":       ext(extKeyShare, []byte{0}),
		"key share data":  ext(extKeyShare, []byte{0, 0x1d, 0, 5, 1}),
		"hrr share":       hrrWithShare,
		"duplicate":       dup,
		"truncated ext":   append(noExt[:len(noExt):len(noExt)], 0, 9, 0, 1),
	}
	for name, in := range bad {
		_, err := ParseServerHello(in)
		require.Error(t, err, name)
	}
	_, err = ParseHelloRetryRequest(hrr12)
	require.ErrorContains(t, err, "version")
	_, err = ParseHelloRetryRequest([]byte{1})
	require.Error(t, err)
}

func TestParseServerKeyExchange(t *testing.T) {
	t.Parallel()
	ec := []byte{3, 0, 0x17, 3, 4, 1, 2, 0xAA}
	ske, err := ParseServerKeyExchange(ec, "ecdhe")
	require.NoError(t, err)
	require.Equal(t, uint16(0x17), ske.Curve)
	ske, err = ParseServerKeyExchange([]byte{1, 9, 9}, "ecdh_anon")
	require.NoError(t, err)
	require.Equal(t, uint8(1), ske.CurveType)
	dh := []byte{0, 2, 0xff, 0xfb, 0, 1, 2, 0, 1, 7}
	ske, err = ParseServerKeyExchange(dh, "dhe")
	require.NoError(t, err)
	require.Equal(t, []byte{0xff, 0xfb}, ske.P)
	rsa := []byte{0, 2, 0xc0, 0x01, 0, 1, 3}
	ske, err = ParseServerKeyExchange(rsa, "rsa_export")
	require.NoError(t, err)
	require.Equal(t, []byte{0xc0, 0x01}, ske.RSAModulus)
	for name, tc := range map[string]struct {
		in  []byte
		kex string
	}{
		"empty ec":    {nil, "ecdhe"},
		"ec no point": {[]byte{3, 0, 0x17, 0}, "ecdhe"},
		"dh short":    {[]byte{0, 2, 1}, "dhe"},
		"dh empty p":  {[]byte{0, 0, 0, 1, 2, 0, 1, 7}, "dh_anon"},
		"rsa short":   {[]byte{0, 5}, "rsa_export"},
		"wrong kex":   {dh, "rsa"},
	} {
		_, err := ParseServerKeyExchange(tc.in, tc.kex)
		require.Error(t, err, name)
	}
}

func certList(certs ...[]byte) []byte {
	var b cryptobyte.Builder
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, c := range certs {
			b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(c) })
		}
	})
	return b.BytesOrPanic()
}

func TestParseCertificateMessages(t *testing.T) {
	t.Parallel()
	got, err := ParseCertificateMsg(certList([]byte{1}, []byte{2, 3}))
	require.NoError(t, err)
	require.Equal(t, [][]byte{{1}, {2, 3}}, got)
	many := make([][]byte, maxChainCerts+1)
	for i := range many {
		many[i] = []byte{byte(i)}
	}
	for name, in := range map[string][]byte{
		"trailing": append(certList([]byte{1}), 0),
		"empty":    certList([]byte{}),
		"too many": certList(many...),
		"short":    {0, 0},
	} {
		_, err := ParseCertificateMsg(in)
		require.Error(t, err, name)
	}

	// TLS 1.3: context, then entries with extensions.
	var b cryptobyte.Builder
	b.AddUint8LengthPrefixed(func(*cryptobyte.Builder) {})
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, c := range [][]byte{{1}, {2}} {
			b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(c) })
			b.AddUint16(0)
		}
	})
	got, err = ParseCertificate13(b.BytesOrPanic())
	require.NoError(t, err)
	require.Equal(t, [][]byte{{1}, {2}}, got)
	_, err = ParseCertificate13([]byte{0, 0, 0, 4, 0, 0, 0, 0})
	require.Error(t, err)
	_, err = ParseCertificate13([]byte{0})
	require.Error(t, err)
	var big cryptobyte.Builder
	big.AddUint8(0)
	big.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		for range maxChainCerts + 1 {
			b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(1) })
			b.AddUint16(0)
		}
	})
	_, err = ParseCertificate13(big.BytesOrPanic())
	require.ErrorContains(t, err, "more than")
}

func sslv2Hello(t *testing.T, typ uint8, specLen, connID uint16) []byte {
	t.Helper()
	var b cryptobyte.Builder
	b.AddUint8(typ)
	b.AddUint8(0)
	b.AddUint8(1)
	b.AddUint16(VersionSSL2)
	b.AddUint16(1)
	b.AddUint16(specLen)
	b.AddUint16(connID)
	b.AddUint8(0x30)
	b.AddBytes(make([]byte, specLen))
	b.AddBytes(make([]byte, connID))
	return b.BytesOrPanic()
}

func TestParseSSLv2ServerHello(t *testing.T) {
	t.Parallel()
	sh, err := ParseSSLv2ServerHello(sslv2Hello(t, sslv2ServerHello, 6, 16))
	require.NoError(t, err)
	require.Len(t, sh.CipherSpecs, 2)
	require.Equal(t, []byte{0x30}, sh.Certificate)
	for name, in := range map[string][]byte{
		"type":      sslv2Hello(t, 5, 3, 16),
		"spec len":  sslv2Hello(t, sslv2ServerHello, 4, 16),
		"conn id":   sslv2Hello(t, sslv2ServerHello, 3, 8),
		"short":     {4, 0},
		"truncated": sslv2Hello(t, sslv2ServerHello, 3, 16)[:12],
	} {
		_, err := ParseSSLv2ServerHello(in)
		require.Error(t, err, name)
	}
	// Record layer.
	rec := append([]byte{0x80, 3}, 1, 2, 3)
	body, err := readSSLv2Record(&recordReader{r: bytes.NewReader(rec)})
	require.NoError(t, err)
	require.Equal(t, []byte{1, 2, 3}, body)
	for name, in := range map[string][]byte{
		"tls alert": alertRecord(40),
		"zero":      {0x80, 0},
		"truncated": {0x80, 5, 1},
		"empty":     {},
	} {
		_, err := readSSLv2Record(&recordReader{r: bytes.NewReader(in)})
		require.Error(t, err, name)
	}
}

// TestCaptures replays server responses recorded from the testenv OpenSSL 3.5 servers
// (go test -tags integration ./internal/tlsprobe -record). S5 is the local-only SSL 3.0 server.
func TestCaptures(t *testing.T) {
	t.Parallel()
	rl := rules.MustLoad()
	load := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join("testdata", "captures", name+".bin")) // #nosec G304 -- fixed test path
		require.NoError(t, err)
		return b
	}
	flight := func(name string) *response { return readServerFlight(readerOf(load(name)), true, rl) }
	hello := func(name string) *response { return readServerFlight(readerOf(load(name)), false, rl) }

	// S1: TLS 1.3 only with SecP384r1MLKEM1024.
	r := hello("s1/tls13-group-11ed")
	require.True(t, r.SH.HRR)
	require.Equal(t, uint16(0x11ED), r.SH.Group)
	require.Equal(t, uint16(0x1302), r.SH.Suite)
	require.Equal(t, uint16(0x11ED), hello("s1/tls13-detect").SH.Group)
	require.Equal(t, AlertHandshakeFailure, hello("s1/tls13-group-001d").Alert.Description)
	require.Equal(t, AlertProtocolVersion, hello("s1/tls12-detect").Alert.Description)
	_, err := readSSLv2Record(&recordReader{r: bytes.NewReader(load("s1/sslv2"))})
	require.Error(t, err)

	// S2: the server follows the client's order (X25519MLKEM768 + x25519).
	require.NotEqual(t, hello("s2/tls13-pref-fwd").SH.Group, hello("s2/tls13-pref-rev").SH.Group)

	// S3: TLS 1.2 flight with certificates and an ECDHE ServerKeyExchange.
	r = flight("s3/tls12-detect")
	require.Equal(t, VersionTLS12, r.SH.Version)
	require.Len(t, r.Certs, 2)
	require.NotNil(t, r.SKE)
	require.True(t, r.SH.SecureRenegotiation)
	r = flight("s3/tls12-curve-0017")
	require.Equal(t, uint16(0x0017), r.SKE.Curve)
	require.Equal(t, AlertInappropriateFallbck, hello("s3/fallback-scsv").Alert.Description)
	require.Equal(t, uint16(0x1301), hello("s3/tls13-suite-1301").SH.Suite)

	// S4: TLS 1.0 with an AES-256-CBC suite.
	r = flight("s4/tls10-detect")
	require.Equal(t, VersionTLS10, r.SH.Version)
	require.Equal(t, uint16(0xC014), r.SH.Suite)

	// S5: SSL 3.0 (recorded from the source-built legacy server).
	r = flight("s5/ssl3-detect")
	require.Equal(t, VersionSSL3, r.SH.Version)
	require.Equal(t, uint16(0x0035), r.SH.Suite)
	require.Len(t, r.Certs, 2)
	require.NotNil(t, hello("s5/tls12-enum").Alert)

	// S8: pure ML-KEM-1024.
	require.Equal(t, uint16(0x0202), hello("s8/tls13-group-0202").SH.Group)

	// S9: DHE with the RFC 5114 §2.3 prime (IKE group 24), with and without ffdhe2048 offered.
	for _, name := range []string{"s9/tls12-dh-default", "s9/tls12-dh-0100"} {
		r = flight(name)
		s := &scanner{o: Options{Rules: rl}}
		d := s.classifyDH(new(big.Int).SetBytes(r.SKE.P))
		require.Equal(t, DHParams{Bits: 2048, Name: "rfc5114-2048-256", Kind: "dhe_fixed_subgroup", IKEGroup: 24}, d, name)
	}
}

func TestReadServerFlight_Errors(t *testing.T) {
	t.Parallel()
	rl := rules.MustLoad()
	r := readServerFlight(readerOf(record(recordHandshake, handshakeMsg(typeCertificate, nil))), true, rl)
	require.ErrorContains(t, r.Err, "expected ServerHello")
	r = readServerFlight(readerOf(record(recordHandshake, handshakeMsg(typeServerHello, []byte{1}))), true, rl)
	require.Error(t, r.Err)
	r = readServerFlight(readerOf([]byte("garbage")), true, rl)
	require.Error(t, r.Err)
	require.False(t, r.accepted())
	// A flight cut short still reports the hello.
	sh := serverHello(0, VersionTLS12, fixed(32, 1), 0xC030, 0, nil)
	r = readServerFlight(readerOf(record(recordHandshake, sh)), true, rl)
	require.True(t, r.accepted())
	require.Nil(t, r.Certs)
	require.True(t, strings.HasPrefix(alertNames[40], "handshake"))
}
