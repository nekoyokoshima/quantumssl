package tlsprobe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// A simulated TLS server for unit tests (no network: net.Pipe). It answers raw probes from a
// configuration, and hands hellos carrying a real key share to a crypto/tls server, so the
// probe's own TLS 1.3 handshake and the crypto/tls fallback run against Go's implementation.

type clientHelloInfo struct {
	recordVersion, version uint16
	suites                 []uint16
	compression            []byte
	groups                 []uint16
	versions               []uint16
	keyShare               bool
	shares                 int
	sslv2                  bool
}

func parseClientHelloRecord(rec []byte) (*clientHelloInfo, error) {
	if len(rec) > 2 && rec[0]&0x80 != 0 {
		return &clientHelloInfo{sslv2: true}, nil
	}
	if len(rec) < 9 || rec[0] != recordHandshake || rec[5] != typeClientHello {
		return nil, errors.New("not a ClientHello record")
	}
	ci := &clientHelloInfo{recordVersion: uint16(rec[1])<<8 | uint16(rec[2])}
	s := cryptobyte.String(rec[9:])
	var random, sid, suites, comp, exts cryptobyte.String
	if !s.ReadUint16(&ci.version) || !s.ReadBytes((*[]byte)(&random), 32) || !s.ReadUint8LengthPrefixed(&sid) ||
		!s.ReadUint16LengthPrefixed(&suites) || !s.ReadUint8LengthPrefixed(&comp) || !s.ReadUint16LengthPrefixed(&exts) {
		return nil, errors.New("malformed ClientHello")
	}
	ci.compression = comp
	for !suites.Empty() {
		var c uint16
		suites.ReadUint16(&c)
		ci.suites = append(ci.suites, c)
	}
	for !exts.Empty() {
		var typ uint16
		var data cryptobyte.String
		exts.ReadUint16(&typ)
		exts.ReadUint16LengthPrefixed(&data)
		switch typ {
		case extSupportedGroups:
			var l cryptobyte.String
			data.ReadUint16LengthPrefixed(&l)
			for !l.Empty() {
				var g uint16
				l.ReadUint16(&g)
				ci.groups = append(ci.groups, g)
			}
		case extSupportedVersions:
			var l cryptobyte.String
			data.ReadUint8LengthPrefixed(&l)
			for !l.Empty() {
				var v uint16
				l.ReadUint16(&v)
				ci.versions = append(ci.versions, v)
			}
		case extKeyShare:
			ci.keyShare = true
			var l cryptobyte.String
			data.ReadUint16LengthPrefixed(&l)
			for !l.Empty() {
				var g uint16
				var d cryptobyte.String
				l.ReadUint16(&g)
				l.ReadUint16LengthPrefixed(&d)
				ci.shares++
			}
		}
	}
	return ci, nil
}

type simServer struct {
	legacy          map[uint16][]uint16 // version -> suites in server preference order
	tls13           bool
	groups13        []uint16
	serverPref      bool
	suites13        []uint16
	curves          []uint16 // TLS 1.2 ECDHE curves, server order
	dhP             *big.Int
	explicitCurve   bool
	chain           [][]byte
	compression     bool
	reneg           bool
	fallbackSCSV    bool
	sslv2           bool
	maxSuites       int  // close the connection when more suites are offered
	noHRR           bool // close instead of answering an empty key_share
	goServer        *tls.Config
	starttls        string
	alertOnLegacy13 bool
}

// alert returns an alert record.
func alertRecord(desc uint8) []byte { return []byte{recordAlert, 3, 3, 0, 2, 2, desc} }

func record(typ uint8, body []byte) []byte {
	return append([]byte{typ, 3, 3, byte(len(body) >> 8), byte(len(body))}, body...)
}

func serverHello(version, legacy uint16, random []byte, suite uint16, comp uint8, exts func(*cryptobyte.Builder)) []byte {
	var b cryptobyte.Builder
	b.AddUint8(typeServerHello)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(legacy)
		b.AddBytes(random)
		b.AddUint8LengthPrefixed(func(*cryptobyte.Builder) {})
		b.AddUint16(suite)
		b.AddUint8(comp)
		if exts != nil {
			b.AddUint16LengthPrefixed(exts)
		}
	})
	_ = version
	return b.BytesOrPanic()
}

func (sv *simServer) maxVersion() uint16 {
	if sv.tls13 {
		return VersionTLS13
	}
	var m uint16
	for v := range sv.legacy {
		m = max(m, v)
	}
	return m
}

// respond computes the raw answer to a ClientHello; handoff=true means "give the connection to
// the crypto/tls server".
func (sv *simServer) respond(rl *rules.Rules, ci *clientHelloInfo) (out []byte, handoff bool) {
	if ci.sslv2 {
		if !sv.sslv2 {
			return nil, false
		}
		var b cryptobyte.Builder
		b.AddUint8(sslv2ServerHello)
		b.AddUint8(0)
		b.AddUint8(1)
		b.AddUint16(VersionSSL2)
		cert := []byte{0x30, 0x00}
		b.AddUint16(uint16(len(cert)))
		b.AddUint16(6)
		b.AddUint16(16)
		b.AddBytes(cert)
		b.AddUint24(0x010080)
		b.AddUint24(0x0700C0)
		b.AddBytes(make([]byte, 16))
		msg := b.BytesOrPanic()
		return append([]byte{0x80 | byte(len(msg)>>8), byte(len(msg))}, msg...), false
	}
	if sv.maxSuites > 0 && len(ci.suites) > sv.maxSuites {
		return nil, false
	}
	if slices.Contains(ci.versions, VersionTLS13) && sv.tls13 {
		if ci.shares > 0 {
			return nil, true
		}
		if sv.noHRR {
			return nil, false
		}
		var group uint16
		if sv.serverPref {
			for _, g := range sv.groups13 {
				if slices.Contains(ci.groups, g) {
					group = g
					break
				}
			}
		} else {
			for _, g := range ci.groups {
				if slices.Contains(sv.groups13, g) {
					group = g
					break
				}
			}
		}
		var suite uint16
		for _, s := range sv.suites13 {
			if slices.Contains(ci.suites, s) {
				suite = s
				break
			}
		}
		if group == 0 || suite == 0 {
			return alertRecord(AlertHandshakeFailure), false
		}
		return record(recordHandshake, serverHello(VersionTLS13, VersionTLS12, helloRetryRandom, suite, 0, func(b *cryptobyte.Builder) {
			b.AddUint16(extSupportedVersions)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(VersionTLS13) })
			b.AddUint16(extKeyShare)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(group) })
		})), false
	}
	if len(ci.versions) > 0 && sv.alertOnLegacy13 {
		return alertRecord(AlertProtocolVersion), false
	}
	if len(ci.versions) > 0 {
		return alertRecord(AlertProtocolVersion), false // TLS 1.3-only hello to a server without TLS 1.3
	}
	// Legacy negotiation: the highest supported version not above the client's.
	var v uint16
	for ver := range sv.legacy {
		if ver <= ci.version && ver > v {
			v = ver
		}
	}
	if v == 0 {
		return alertRecord(AlertProtocolVersion), false
	}
	if sv.fallbackSCSV && slices.Contains(ci.suites, suiteFallbackSCSV) && v < sv.maxVersion() {
		return alertRecord(AlertInappropriateFallbck), false
	}
	var suite uint16
	for _, s := range sv.legacy[v] {
		if slices.Contains(ci.suites, s) {
			suite = s
			break
		}
	}
	if suite == 0 {
		return alertRecord(AlertHandshakeFailure), false
	}
	su, _ := rl.SuiteByCode(suite)
	var curve uint16
	if su.Kex == "ecdhe" || su.Kex == "ecdh_anon" {
		for _, c := range sv.curves {
			if slices.Contains(ci.groups, c) {
				curve = c
				break
			}
		}
		if curve == 0 {
			return alertRecord(AlertHandshakeFailure), false
		}
	}
	comp := uint8(0)
	if sv.compression && bytes.Contains(ci.compression, []byte{1}) {
		comp = 1
	}
	random := make([]byte, 32)
	out = record(recordHandshake, serverHello(v, v, random, suite, comp, func(b *cryptobyte.Builder) {
		if sv.reneg {
			b.AddUint16(extRenegotiationInfo)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
		}
	}))
	var flight []byte
	if su.Auth != "anon" {
		var b cryptobyte.Builder
		b.AddUint8(typeCertificate)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
				for _, c := range sv.chain {
					b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(c) })
				}
			})
		})
		flight = append(flight, b.BytesOrPanic()...)
	}
	var ske cryptobyte.Builder
	hasSKE := true
	switch su.Kex {
	case "ecdhe", "ecdh_anon":
		if sv.explicitCurve {
			ske.AddUint8(1)
		} else {
			ske.AddUint8(3)
			ske.AddUint16(curve)
			ske.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte{4, 1, 2}) })
		}
	case "dhe", "dh_anon", "dhe_export", "dh_anon_export":
		ske.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sv.dhP.Bytes()) })
		ske.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte{2}) })
		ske.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte{7}) })
	default:
		hasSKE = false
	}
	if hasSKE {
		body := ske.BytesOrPanic()
		flight = append(flight, handshakeMsg(typeServerKeyExchange, body)...)
	}
	flight = append(flight, handshakeMsg(typeServerHelloDone, nil)...)
	// Split the flight across two records to exercise reassembly.
	half := len(flight) / 2
	out = append(out, record(recordHandshake, flight[:half])...)
	out = append(out, record(recordHandshake, flight[half:])...)
	return out, false
}

// prefixConn replays bytes already read before handing the connection on.
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) { return p.r.Read(b) }

func readHelloRecord(c net.Conn) ([]byte, error) {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return nil, err
	}
	if hdr[0]&0x80 != 0 {
		n := int(hdr[0]&0x7f)<<8 | int(hdr[1])
		body := make([]byte, n)
		_, err := io.ReadFull(c, body)
		return append(hdr, body...), err
	}
	rest := make([]byte, 3)
	if _, err := io.ReadFull(c, rest); err != nil {
		return nil, err
	}
	n := int(rest[1])<<8 | int(rest[2])
	body := make([]byte, n)
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, err
	}
	return append(append(hdr, rest...), body...), nil
}

func (sv *simServer) serve(rl *rules.Rules, c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if sv.starttls != "" {
		if err := fakeStartTLSServer(c, sv.starttls); err != nil {
			return
		}
	}
	rec, err := readHelloRecord(c)
	if err != nil {
		return
	}
	ci, err := parseClientHelloRecord(rec)
	if err != nil {
		return
	}
	out, handoff := sv.respond(rl, ci)
	if handoff {
		if sv.goServer == nil {
			return
		}
		tc := tls.Server(&prefixConn{Conn: c, r: io.MultiReader(bytes.NewReader(rec), c)}, sv.goServer)
		if tc.Handshake() == nil {
			buf := make([]byte, 64)
			_, _ = tc.Read(buf) // keep the connection until the client closes
		}
		return
	}
	if len(out) == 0 {
		return // nothing to say: close, as real servers do
	}
	_, _ = c.Write(out)
	// Drain until the client closes, as a real server would.
	_, _ = io.Copy(io.Discard, c)
}

// pipeDialer connects every dial to a fresh simulated server.
type pipeDialer struct {
	sv    *simServer
	rl    *rules.Rules
	dials atomic.Int64
	fail  bool
	wg    sync.WaitGroup
}

func (d *pipeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.dials.Add(1)
	if d.fail {
		return nil, errors.New("connection refused")
	}
	client, server := net.Pipe()
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		d.sv.serve(d.rl, server)
	}()
	return client, nil
}

type fakeResolver struct {
	ips []netip.Addr
	err error
}

func (f fakeResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return f.ips, f.err
}

// testChain makes a two-certificate chain and a crypto/tls server config for it.
func testChain(t testing.TB, ec bool) ([][]byte, *tls.Config) {
	t.Helper()
	var rk, lk any
	if ec {
		r, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		l, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		rk, lk = r, l
	} else {
		r, _ := rsa.GenerateKey(rand.Reader, 2048)
		l, _ := rsa.GenerateKey(rand.Reader, 2048)
		rk, lk = r, l
	}
	now := time.Now()
	rootT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sim root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootT, rootT, publicOf(rk), rk)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rootDER)
	leafT := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "sim leaf"}, DNSNames: []string{"sim.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafT, root, publicOf(lk), rk)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		Certificates:     []tls.Certificate{{Certificate: [][]byte{leafDER, rootDER}, PrivateKey: lk}},
		CurvePreferences: []tls.CurveID{tls.MLKEM1024, tls.SecP384r1MLKEM1024, tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
		MinVersion:       tls.VersionTLS12,
	}
	return [][]byte{leafDER, rootDER}, cfg
}

func publicOf(k any) any {
	switch k := k.(type) {
	case *rsa.PrivateKey:
		return &k.PublicKey
	case *ecdsa.PrivateKey:
		return &k.PublicKey
	}
	return nil
}

// simScan runs a scan against a simulated server.
func simScan(t *testing.T, sv *simServer, mutate func(*Options)) (*Result, *pipeDialer, error) {
	t.Helper()
	rl := rules.MustLoad()
	d := &pipeDialer{sv: sv, rl: rl}
	o := Options{Rules: rl, Dialer: d, Resolver: fakeResolver{ips: []netip.Addr{netip.MustParseAddr("192.0.2.10")}},
		Rate: -1, Timeout: 5 * time.Second, TicketWindow: 500 * time.Millisecond, Concurrency: 4}
	if mutate != nil {
		mutate(&o)
	}
	res, err := Scan(context.Background(), Target{Host: "sim.test", Port: 443, StartTLS: sv.starttls}, o)
	d.wg.Wait()
	return res, d, err
}
