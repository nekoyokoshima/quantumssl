package tlsprobe

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net"
	"slices"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/cryptobyte"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
)

// The probe's own TLS 1.3 client (D-077). It exists because Go 1.27's crypto/tls omits ML-DSA
// from signature_algorithms_cert (go.dev/issue/82536), so OpenSSL servers with ML-DSA chains
// refuse it. It does exactly what chain collection and the 0-RTT check need: a real key share,
// the key schedule, decryption of the server's handshake, the Certificate message, the client
// Finished, then the session tickets. It does not check CertificateVerify: the chain's trust is
// decided in internal/certs, and the probe sends no application data. All traffic secrets stay
// in memory and are wiped when the handshake ends; nothing is logged or reported.

const (
	typeEncryptedExtensions uint8 = 8
	typeCertificateRequest  uint8 = 13
	typeCertificateVerify   uint8 = 15
	typeFinished            uint8 = 20
)

// ownSuites are the TLS 1.3 suites the own handshake can protect records with.
var ownSuites = []uint16{0x1302, 0x1301, 0x1303}

type suiteParams struct {
	hash   func() hash.Hash
	keyLen int
	chacha bool
}

func paramsFor(suite uint16) (suiteParams, error) {
	switch suite {
	case 0x1301:
		return suiteParams{hash: sha256.New, keyLen: 16}, nil
	case 0x1302:
		return suiteParams{hash: sha512.New384, keyLen: 32}, nil
	case 0x1303:
		return suiteParams{hash: sha256.New, keyLen: 32, chacha: true}, nil
	}
	return suiteParams{}, fmt.Errorf("suite 0x%04x not supported by the probe's own handshake", suite)
}

// expandLabel is HKDF-Expand-Label (RFC 9846 §7.1).
func expandLabel(h func() hash.Hash, secret []byte, label string, context []byte, n int) ([]byte, error) {
	if n < 1 || n > 255 {
		return nil, fmt.Errorf("HKDF-Expand-Label length %d out of range", n)
	}
	var b cryptobyte.Builder
	b.AddUint16(uint16(n))
	b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte("tls13 " + label)) })
	b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(context) })
	return hkdf.Expand(h, secret, string(b.BytesOrPanic()), n)
}

// recordCipher protects TLS 1.3 records in one direction.
type recordCipher struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

func newRecordCipher(p suiteParams, secret []byte) (*recordCipher, error) {
	key, err := expandLabel(p.hash, secret, "key", nil, p.keyLen)
	if err != nil {
		return nil, err
	}
	defer wipe(key)
	iv, err := expandLabel(p.hash, secret, "iv", nil, 12)
	if err != nil {
		return nil, err
	}
	var aead cipher.AEAD
	if p.chacha {
		aead, err = chacha20poly1305.New(key)
	} else {
		var block cipher.Block
		if block, err = aes.NewCipher(key); err == nil {
			aead, err = cipher.NewGCM(block)
		}
	}
	if err != nil {
		return nil, err
	}
	return &recordCipher{aead: aead, iv: iv}, nil
}

func (rc *recordCipher) nonce() []byte {
	n := slices.Clone(rc.iv)
	var sb [8]byte
	binary.BigEndian.PutUint64(sb[:], rc.seq)
	for i := range 8 {
		n[4+i] ^= sb[i]
	}
	rc.seq++
	return n
}

// open decrypts one record (header included) and returns the inner content type and content.
func (rc *recordCipher) open(rec []byte) (uint8, []byte, error) {
	pt, err := rc.aead.Open(nil, rc.nonce(), rec[5:], rec[:5])
	if err != nil {
		return 0, nil, err
	}
	i := len(pt) - 1
	for i >= 0 && pt[i] == 0 {
		i--
	}
	if i < 0 {
		return 0, nil, errors.New("record without content type")
	}
	return pt[i], pt[:i], nil
}

// seal encrypts content of a content type into one record. The probe only seals its own short
// handshake messages (an empty Certificate, a Finished).
func (rc *recordCipher) seal(typ uint8, content []byte) ([]byte, error) {
	inner := append(slices.Clone(content), typ)
	n := len(inner) + rc.aead.Overhead()
	if n < 0 || n > maxRecordLen {
		return nil, errors.New("record too large to seal")
	}
	var b cryptobyte.Builder
	b.AddUint8(recordApplicationData)
	b.AddUint16(VersionTLS12)
	b.AddUint16(uint16(n))
	hdr := b.BytesOrPanic()
	return rc.aead.Seal(hdr, rc.nonce(), inner, hdr), nil
}

// rawRecords reads whole records with the probe's limits, returning the header with the body.
type rawRecords struct {
	rr *recordReader
}

func (r *rawRecords) next() ([]byte, error) {
	typ, body, err := r.rr.next()
	if err != nil {
		return nil, err
	}
	var b cryptobyte.Builder
	b.AddUint8(typ)
	b.AddUint16(VersionTLS12)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(body) })
	return b.Bytes()
}

func handshakeMsg(typ uint8, body []byte) []byte {
	var b cryptobyte.Builder
	b.AddUint8(typ)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(body) })
	return b.BytesOrPanic()
}

// ParseCertificate13 parses a TLS 1.3 Certificate message body into DER certificates.
func ParseCertificate13(body []byte) ([][]byte, error) {
	s := cryptobyte.String(body)
	var ctx, list cryptobyte.String
	if !s.ReadUint8LengthPrefixed(&ctx) || !s.ReadUint24LengthPrefixed(&list) || !s.Empty() {
		return nil, fmt.Errorf("certificate: %w", errDecode)
	}
	var out [][]byte
	for !list.Empty() {
		var der []byte
		var exts cryptobyte.String
		if !list.ReadUint24LengthPrefixed((*cryptobyte.String)(&der)) || !list.ReadUint16LengthPrefixed(&exts) || len(der) == 0 {
			return nil, fmt.Errorf("certificate: entry: %w", errDecode)
		}
		if len(out) == maxChainCerts {
			return nil, fmt.Errorf("certificate: more than %d certificates", maxChainCerts)
		}
		out = append(out, der)
	}
	return out, nil
}

// ownHandshake runs the probe's TLS 1.3 handshake with one group, offering sigAlgs in
// signature_algorithms, and returns the chain and the 0-RTT status. A nil result means the
// server did not complete the handshake with us (failure explains why); an error means the scan
// must stop.
func (s *scanner) ownHandshake(ctx context.Context, group uint16, suites, sigAlgs []uint16) (hr *handshakeResult, failure string, err error) {
	ks, err := newKeyShare(group, s.o.Rand)
	if err != nil {
		return nil, reason(err), nil
	}
	c, err := s.dial(ctx)
	if err != nil {
		if errors.Is(err, ErrTooManyConnections) || ctx.Err() != nil {
			return nil, "", err
		}
		return nil, reason(err), nil
	}
	defer c.Close()
	ch := s.hello13([]uint16{group}, suites)
	ch.SigAlgs = sigAlgs
	hr, err = runOwnHandshake(c, ch, ks, s.o.Now, s.o.TicketWindow)
	if err != nil {
		return nil, reason(err), nil
	}
	return hr, "", nil
}

func groupName(s *scanner, code uint16) string {
	if g, ok := s.o.Rules.GroupByCode(code); ok {
		return g.Name
	}
	return fmt.Sprintf("0x%04x", code)
}

// runOwnHandshake performs the handshake on an open connection (separate for tests).
func runOwnHandshake(c net.Conn, ch *ClientHello, ks *keyShare, now func() time.Time, window time.Duration) (*handshakeResult, error) {
	ch.Shares = []KeyShareEntry{{Group: ks.group, Data: ks.data()}}
	ch.KeyShare = true
	chMsg := ch.Marshal()
	if _, err := c.Write(ch.Record()); err != nil {
		return nil, err
	}
	rec := &rawRecords{rr: &recordReader{r: c}}
	hr := &handshakeReader{rr: rec.rr}

	// ServerHello (cleartext).
	typ, body, err := hr.next()
	if err != nil {
		return nil, err
	}
	if typ != typeServerHello {
		return nil, fmt.Errorf("expected ServerHello, got type %d", typ)
	}
	sh, err := ParseServerHello(body)
	switch {
	case err != nil:
		return nil, err
	case sh.HRR:
		return nil, errors.New("server sent a HelloRetryRequest for a group it accepted alone")
	case sh.Version != VersionTLS13:
		return nil, fmt.Errorf("server negotiated 0x%04x", sh.Version)
	case !sh.HasGroup || sh.Group != ks.group:
		return nil, errors.New("server key share is for another group")
	case !slices.Contains(ch.Suites, sh.Suite):
		return nil, fmt.Errorf("server chose suite 0x%04x, which was not offered", sh.Suite)
	}
	if len(hr.buf) > 0 {
		return nil, errors.New("unexpected data after ServerHello")
	}
	p, err := paramsFor(sh.Suite)
	if err != nil {
		return nil, err
	}
	shared, err := ks.shared(sh.KeyShare)
	if err != nil {
		return nil, err
	}
	defer wipe(shared)

	transcript := p.hash()
	transcript.Write(chMsg)
	transcript.Write(handshakeMsg(typeServerHello, body))
	hlen := transcript.Size()

	// Key schedule (RFC 9846 §7.1).
	zeros := make([]byte, hlen)
	early, err := hkdf.Extract(p.hash, zeros, zeros)
	if err != nil {
		return nil, err
	}
	emptyHash := p.hash().Sum(nil)
	derived, err := expandLabel(p.hash, early, "derived", emptyHash, hlen)
	if err != nil {
		return nil, err
	}
	hs, err := hkdf.Extract(p.hash, shared, derived)
	if err != nil {
		return nil, err
	}
	defer wipe(hs)
	th := transcript.Sum(nil)
	cHS, err := expandLabel(p.hash, hs, "c hs traffic", th, hlen)
	if err != nil {
		return nil, err
	}
	defer wipe(cHS)
	sHS, err := expandLabel(p.hash, hs, "s hs traffic", th, hlen)
	if err != nil {
		return nil, err
	}
	defer wipe(sHS)
	serverHS, err := newRecordCipher(p, sHS)
	if err != nil {
		return nil, err
	}

	// Encrypted server flight: EncryptedExtensions, [CertificateRequest], Certificate,
	// CertificateVerify, Finished.
	var chain [][]byte
	var certRequested bool
	var pending []byte
	for done := false; !done; {
		r, err := rec.next()
		if err != nil {
			return nil, err
		}
		switch r[0] {
		case recordChangeCipherSpec:
			continue // middlebox compatibility (RFC 9846 Appendix D.4)
		case recordAlert:
			if a, err := ParseAlert(r[5:]); err == nil {
				return nil, a
			}
			return nil, errors.New("malformed alert")
		case recordApplicationData:
		default:
			return nil, errUnexpectedRecord
		}
		ct, content, err := serverHS.open(r)
		if err != nil {
			return nil, errors.New("server handshake record did not decrypt")
		}
		if ct == recordAlert {
			if a, err := ParseAlert(content); err == nil {
				return nil, a
			}
		}
		if ct != recordHandshake {
			return nil, errors.New("unexpected encrypted content type")
		}
		pending = append(pending, content...)
		for len(pending) >= 4 {
			n := int(pending[1])<<16 | int(pending[2])<<8 | int(pending[3])
			if n > maxHandshakeLen {
				return nil, errors.New("handshake message too large")
			}
			if len(pending) < 4+n {
				break
			}
			msg := pending[:4+n]
			pending = pending[4+n:]
			switch msg[0] {
			case typeEncryptedExtensions, typeCertificateVerify:
			case typeCertificateRequest:
				certRequested = true
			case typeCertificate:
				if chain, err = ParseCertificate13(msg[4:]); err != nil {
					return nil, err
				}
			case typeFinished:
				fk, err := expandLabel(p.hash, sHS, "finished", nil, hlen)
				if err != nil {
					return nil, err
				}
				mac := hmac.New(p.hash, fk)
				mac.Write(transcript.Sum(nil))
				if subtle.ConstantTimeCompare(mac.Sum(nil), msg[4:]) != 1 {
					return nil, errors.New("server Finished does not verify")
				}
				done = true
			default:
				return nil, fmt.Errorf("unexpected handshake message %d", msg[0])
			}
			transcript.Write(msg)
			if done {
				break
			}
		}
	}
	if len(chain) == 0 {
		return nil, errors.New("server sent no certificate")
	}

	// Application traffic secret for the server, then the client's flight.
	derived2, err := expandLabel(p.hash, hs, "derived", emptyHash, hlen)
	if err != nil {
		return nil, err
	}
	master, err := hkdf.Extract(p.hash, zeros, derived2)
	if err != nil {
		return nil, err
	}
	defer wipe(master)
	sAP, err := expandLabel(p.hash, master, "s ap traffic", transcript.Sum(nil), hlen)
	if err != nil {
		return nil, err
	}
	defer wipe(sAP)
	clientHS, err := newRecordCipher(p, cHS)
	if err != nil {
		return nil, err
	}
	out := []byte{recordChangeCipherSpec, 3, 3, 0, 1, 1}
	if certRequested {
		empty := handshakeMsg(typeCertificate, []byte{0, 0, 0, 0}) // no context, no certificates
		transcript.Write(empty)
		rec, err := clientHS.seal(recordHandshake, empty)
		if err != nil {
			return nil, err
		}
		out = append(out, rec...)
	}
	fk, err := expandLabel(p.hash, cHS, "finished", nil, hlen)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(p.hash, fk)
	mac.Write(transcript.Sum(nil))
	fin, err := clientHS.seal(recordHandshake, handshakeMsg(typeFinished, mac.Sum(nil)))
	if err != nil {
		return nil, err
	}
	out = append(out, fin...)

	// Session tickets (R14). The Finished is sent while reading: some servers (crypto/tls) send
	// their tickets before they read the client's Finished, and neither side may block the other.
	result := &handshakeResult{Version: VersionTLS13, Chain: chain}
	serverAP, err := newRecordCipher(p, sAP)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(now().Add(window))
	wrote := make(chan error, 1)
	go func() {
		_, err := c.Write(out)
		wrote <- err
	}()
	var hsData []byte
	var tickets []uint32
	for {
		r, err := rec.next()
		if err != nil {
			break // deadline, close or EOF: the window is over
		}
		if r[0] != recordApplicationData {
			continue
		}
		ct, content, err := serverAP.open(r)
		if err != nil || ct == recordAlert {
			break
		}
		if ct != recordHandshake {
			continue
		}
		hsData = append(hsData, content...)
		t, rest, err := splitTickets(hsData)
		if err != nil {
			return nil, err
		}
		hsData = rest
		if len(t) > 0 {
			tickets = append(tickets, t...)
			_ = c.SetReadDeadline(now().Add(300 * time.Millisecond))
		}
	}
	if werr := <-wrote; werr != nil && len(tickets) == 0 {
		result.EarlyData, result.EarlyDataNote = algo.Unknown, "0-RTT could not be checked: the client Finished could not be sent."
		return result, nil
	}
	result.EarlyData, result.EarlyDataNote = earlyDataVerdict(tickets, window)
	return result, nil
}

// splitTickets parses complete post-handshake messages and returns max_early_data_size per
// NewSessionTicket plus any incomplete remainder.
func splitTickets(data []byte) ([]uint32, []byte, error) {
	var out []uint32
	for len(data) >= 4 {
		n := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
		if n > maxHandshakeLen {
			return nil, nil, errors.New("post-handshake message too large")
		}
		if len(data) < 4+n {
			break
		}
		t, err := parseTickets(data[:4+n])
		if err != nil {
			return nil, nil, err
		}
		out = append(out, t...)
		data = data[4+n:]
	}
	return out, bytes.Clone(data), nil
}

// earlyDataVerdict turns the tickets seen into the R14 evidence (D-069).
func earlyDataVerdict(tickets []uint32, window time.Duration) (algo.Tri, string) {
	if len(tickets) == 0 {
		return algo.No, fmt.Sprintf("No session ticket arrived within %s, so 0-RTT is not possible.", window)
	}
	for _, max := range tickets {
		if max > 0 {
			return algo.Yes, fmt.Sprintf("A session ticket allows %d bytes of early data.", max)
		}
	}
	return algo.No, fmt.Sprintf("%d session ticket(s) received, none allowing early data.", len(tickets))
}
