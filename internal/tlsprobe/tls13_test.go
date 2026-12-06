package tlsprobe

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/cryptobyte"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
)

// serverSide plays the server half of a key exchange from the client's share, following the
// RFC 10024 layouts, and returns the server share and the expected shared secret.
func serverSide(t *testing.T, group uint16, client []byte) (share, secret []byte) {
	t.Helper()
	ecdhPart := func(c ecdh.Curve, pub []byte) ([]byte, []byte) {
		p, err := c.NewPublicKey(pub)
		require.NoError(t, err)
		k, err := c.GenerateKey(rand.Reader)
		require.NoError(t, err)
		ss, err := k.ECDH(p)
		require.NoError(t, err)
		return k.PublicKey().Bytes(), ss
	}
	kem768 := func(ek []byte) ([]byte, []byte) {
		k, err := mlkem.NewEncapsulationKey768(ek)
		require.NoError(t, err)
		ss, ct := k.Encapsulate()
		return ct, ss
	}
	kem1024 := func(ek []byte) ([]byte, []byte) {
		k, err := mlkem.NewEncapsulationKey1024(ek)
		require.NoError(t, err)
		ss, ct := k.Encapsulate()
		return ct, ss
	}
	cat := func(a, b []byte) []byte { return append(append([]byte{}, a...), b...) }
	switch group {
	case groupX25519:
		return ecdhPart(ecdh.X25519(), client)
	case groupSecp256r1:
		return ecdhPart(ecdh.P256(), client)
	case groupSecp384r1:
		return ecdhPart(ecdh.P384(), client)
	case groupSecp521r1:
		return ecdhPart(ecdh.P521(), client)
	case groupMLKEM512:
		pk, err := mlkem512.Scheme().UnmarshalBinaryPublicKey(client)
		require.NoError(t, err)
		ct, ss, err := mlkem512.Scheme().Encapsulate(pk)
		require.NoError(t, err)
		return ct, ss
	case groupMLKEM768:
		return kem768(client)
	case groupMLKEM1024:
		return kem1024(client)
	case groupX25519MLKEM768: // ML-KEM first (RFC 10024)
		require.Len(t, client, 1216)
		ct, ss1 := kem768(client[:1184])
		pub, ss2 := ecdhPart(ecdh.X25519(), client[1184:])
		return cat(ct, pub), cat(ss1, ss2)
	case groupSecP256r1MLKEM768: // ECDH first
		require.Len(t, client, 1249)
		pub, ss1 := ecdhPart(ecdh.P256(), client[:65])
		ct, ss2 := kem768(client[65:])
		return cat(pub, ct), cat(ss1, ss2)
	case groupSecP384r1MLKEM1024: // ECDH first
		require.Len(t, client, 1665)
		pub, ss1 := ecdhPart(ecdh.P384(), client[:97])
		ct, ss2 := kem1024(client[97:])
		share := cat(pub, ct)
		require.Len(t, share, 1665)
		return share, cat(ss1, ss2)
	}
	t.Fatalf("group 0x%04x", group)
	return nil, nil
}

func TestKeyShares(t *testing.T) {
	t.Parallel()
	for _, g := range computableGroups {
		ks, err := newKeyShare(g, rand.Reader)
		require.NoError(t, err)
		share, want := serverSide(t, g, ks.data())
		got, err := ks.shared(share)
		require.NoError(t, err, "0x%04x", g)
		require.Equal(t, want, got, "0x%04x", g)
		_, err = ks.shared(share[1:])
		require.Error(t, err, "short share 0x%04x", g)
	}
	_, err := newKeyShare(0x001E, rand.Reader) // x448
	require.ErrorIs(t, err, errGroupNotComputable)
	ks, _ := newKeyShare(groupX25519, rand.Reader)
	_, err = ks.shared(make([]byte, 31))
	require.Error(t, err)
	_, err = newKeyShare(groupMLKEM512, bytes.NewReader(nil))
	require.Error(t, err)
	p512, _ := newMLKEM512(rand.Reader)
	p512.sk = []byte{1}
	_, err = p512.shared(make([]byte, mlkem512.CiphertextSize))
	require.Error(t, err)
	p256, _ := newKeyShare(groupSecp256r1, rand.Reader)
	_, err = p256.shared(make([]byte, 65)) // not a point
	require.Error(t, err)
}

func ticketMsg(maxEarly uint32, withEarly bool) []byte {
	var b cryptobyte.Builder
	b.AddUint32(7200)
	b.AddUint32(1)
	b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) })
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte("ticket")) })
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		if withEarly {
			b.AddUint16(extEarlyData)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint32(maxEarly) })
		}
		b.AddUint16(0xFAFA) // GREASE-style unknown extension
		b.AddUint16(0)
	})
	return handshakeMsg(typeNewSessionTicket, b.BytesOrPanic())
}

func TestTickets(t *testing.T) {
	t.Parallel()
	data := append(ticketMsg(16384, true), ticketMsg(0, false)...)
	data = append(data, handshakeMsg(24, []byte{0})...) // KeyUpdate: skipped
	got, rest, err := splitTickets(append(data, 4, 0))  // plus an incomplete message
	require.NoError(t, err)
	require.Equal(t, []uint32{16384, 0}, got)
	require.Equal(t, []byte{4, 0}, rest)
	_, _, err = splitTickets([]byte{4, 0xff, 0xff, 0xff})
	require.Error(t, err)
	_, _, err = splitTickets(handshakeMsg(typeNewSessionTicket, []byte{1}))
	require.Error(t, err)
	for name, body := range map[string][]byte{
		"short":     {0, 0},
		"ext":       append(ticketMsg(0, false)[4:len(ticketMsg(0, false))-4], 0, 4, 0, 42),
		"early len": func() []byte { m := ticketMsg(1, true); return append(m[4:len(m)-10], 0, 6, 0, 42, 0, 2, 0, 1) }(),
	} {
		_, err := parseTickets(handshakeMsg(typeNewSessionTicket, body))
		require.Error(t, err, name)
	}

	w := 2 * time.Second
	tri, note := earlyDataVerdict(nil, w)
	require.Equal(t, algo.No, tri)
	require.Contains(t, note, "No session ticket arrived within 2s")
	tri, _ = earlyDataVerdict([]uint32{0, 0}, w)
	require.Equal(t, algo.No, tri)
	tri, note = earlyDataVerdict([]uint32{0, 16384}, w)
	require.Equal(t, algo.Yes, tri)
	require.Contains(t, note, "16384")
}

func TestRecordCipher(t *testing.T) {
	t.Parallel()
	for _, suite := range ownSuites {
		p, err := paramsFor(suite)
		require.NoError(t, err)
		secret := bytes.Repeat([]byte{7}, p.hash().Size())
		w, err := newRecordCipher(p, secret)
		require.NoError(t, err)
		r, _ := newRecordCipher(p, secret)
		rec, err := w.seal(recordHandshake, []byte("hello"))
		require.NoError(t, err)
		ct, content, err := r.open(rec)
		require.NoError(t, err)
		require.Equal(t, recordHandshake, ct)
		require.Equal(t, []byte("hello"), content)
		_, _, err = r.open(rec) // wrong sequence number now
		require.Error(t, err)
		// Inner plaintext of zeros only: no content type.
		w2, _ := newRecordCipher(p, secret)
		r2, _ := newRecordCipher(p, secret)
		hdr := []byte{recordApplicationData, 3, 3, 0, byte(1 + w2.aead.Overhead())}
		zero := w2.aead.Seal(hdr, w2.nonce(), []byte{0}, hdr)
		_, _, err = r2.open(zero)
		require.Error(t, err)
		_, err = w.seal(recordHandshake, make([]byte, maxRecordLen))
		require.Error(t, err)
	}
	_, err := paramsFor(0x1304)
	require.Error(t, err)
}

// handshakeScript runs runOwnHandshake against a server that sends fixed bytes.
func handshakeScript(t *testing.T, server []byte) error {
	t.Helper()
	client, srv := pipePair(t)
	go func() {
		_, _ = readHelloRecord(srv)
		_, _ = srv.Write(server)
		_ = srv.Close()
	}()
	ks, err := newKeyShare(groupX25519, rand.Reader)
	require.NoError(t, err)
	ch := &ClientHello{Version: VersionTLS12, Suites: []uint16{0x1302}, Groups: []uint16{groupX25519}, SupportedVersions: []uint16{VersionTLS13}}
	_, err = runOwnHandshake(client, ch, ks, time.Now, time.Second)
	return err
}

func sh13(suite, group uint16, share []byte, hrr bool) []byte {
	random := bytes.Repeat([]byte{1}, 32)
	if hrr {
		random = helloRetryRandom
	}
	return record(recordHandshake, serverHello(0, VersionTLS12, random, suite, 0, func(b *cryptobyte.Builder) {
		b.AddUint16(extSupportedVersions)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(VersionTLS13) })
		b.AddUint16(extKeyShare)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(group)
			if !hrr {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(share) })
			}
		})
	}))
}

func TestOwnHandshake_Failures(t *testing.T) {
	t.Parallel()
	x := bytes.Repeat([]byte{9}, 32)
	tls12 := record(recordHandshake, serverHello(0, VersionTLS12, bytes.Repeat([]byte{1}, 32), 0xC030, 0, nil))
	cases := map[string][]byte{
		"alert":            alertRecord(AlertHandshakeFailure),
		"not server hello": record(recordHandshake, handshakeMsg(typeCertificate, nil)),
		"bad server hello": record(recordHandshake, handshakeMsg(typeServerHello, []byte{1})),
		"hrr":              sh13(0x1302, groupX25519, nil, true),
		"tls12":            tls12,
		"other group":      sh13(0x1302, groupSecp256r1, x, false),
		"suite":            sh13(0x1301, groupX25519, x, false),
		"bad share":        sh13(0x1302, groupX25519, x[:31], false),
		"no flight":        sh13(0x1302, groupX25519, x, false),
		"garbage record":   append(sh13(0x1302, groupX25519, x, false), record(recordApplicationData, []byte("not encrypted with that key"))...),
		"plain alert":      append(sh13(0x1302, groupX25519, x, false), alertRecord(40)...),
		"bad plain alert":  append(sh13(0x1302, groupX25519, x, false), record(recordAlert, []byte{9, 9})...),
		"handshake record": append(sh13(0x1302, groupX25519, x, false), record(recordHandshake, []byte{1})...),
		"trailing data":    append(sh13(0x1302, groupX25519, x, false)[:len(sh13(0x1302, groupX25519, x, false))], 0),
	}
	// "trailing data": a second handshake message in the ServerHello record.
	shRec := sh13(0x1302, groupX25519, x, false)
	extra := append(shRec[5:], handshakeMsg(typeServerHelloDone, nil)...)
	cases["trailing data"] = record(recordHandshake, extra)
	for name, srv := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			require.Error(t, handshakeScript(t, srv))
		})
	}
	// The client cannot even send its hello.
	client, srv := net.Pipe()
	_ = srv.Close()
	ks, _ := newKeyShare(groupX25519, rand.Reader)
	_, err := runOwnHandshake(client, &ClientHello{}, ks, time.Now, time.Second)
	require.Error(t, err)
}
