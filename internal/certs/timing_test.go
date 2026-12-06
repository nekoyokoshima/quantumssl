//go:build !race

package certs

// Timing tests of the private-key detector (review 5). They have a fixed wall-clock limit, so they
// are left out of race builds, whose speed varies far too much between machines. `make check` runs
// the unit tests once without the race detector for them.

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"
)

// timingLimit is for 1 MiB, the portal's upload limit. The slowest input here takes 17 ms on an
// M-series Mac; the quadratic versions took 36 s (R5-H1) and 87 s (R5-H2).
const timingLimit = 2 * time.Second

// checkTime runs the detector on an input without a key, and stops waiting at the limit.
func checkTime(t *testing.T, data []byte) {
	t.Helper()
	done := make(chan bool, 1)
	go func() { done <- ContainsPrivateKey(data) }()
	select {
	case found := <-done:
		if found {
			t.Errorf("%d bytes without a key were reported as a key", len(data))
		}
	case <-time.After(timingLimit):
		t.Fatalf("ContainsPrivateKey on %d bytes did not finish within %v", len(data), timingLimit)
	}
}

// R5-H1: ContainsPrivateKey called pem.Decode once for every "-----BEGIN " in the input, and each
// call read to the end of the input, so a 1 MiB upload of PEM markers cost tens of seconds of CPU.
// The portal runs it on every upload part before the CSRF check and again in ParseBytes.
func TestReview5_ContainsPrivateKeyQuadraticOnPEMMarkers(t *testing.T) {
	unit := []byte("\n-----BEGIN X-----\n-----END Y-----\n")
	checkTime(t, bytes.Repeat(unit, PortalMaxBytes/len(unit)))
}

// review5DERLength is a DER length (minimal form).
func review5DERLength(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n < 0x100:
		return []byte{0x81, byte(n)}
	case n < 0x10000:
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
	return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
}

// review5ArcsOK reports whether b reads as OBJECT IDENTIFIER arcs (no leading 0x80, at most four
// bytes an arc) and ends on an arc's last byte.
func review5ArcsOK(b []byte) bool {
	start, n := true, 0
	for _, c := range b {
		if start && c == 0x80 {
			return false
		}
		if n++; n > 4 {
			return false
		}
		start = c&0x80 == 0
		if start {
			n = 0
		}
	}
	return start
}

// review5NestedOIDs builds about size bytes of DER in which every level is
// SEQUENCE { INTEGER 0, SEQUENCE { OBJECT IDENTIFIER <the next level> } }: the shape of a PKCS#8
// PrivateKeyInfo up to its algorithm, with no key. The bytes of each level are valid OID arcs, so
// the OID of level k is the whole of levels k+1..n. derKeyInside tries every 0x30 and isPKCS8
// parses each level's OID in full (allocating 8 bytes per OID byte), so the work is quadratic.
func review5NestedOIDs(size int) []byte {
	header := func(content int) []byte {
		oid := append([]byte{0x06}, review5DERLength(content)...)
		alg := append(append([]byte{0x30}, review5DERLength(len(oid)+content)...), oid...)
		inner := append([]byte{0x02, 0x01, 0x00}, alg...)
		return append(append([]byte{0x30}, review5DERLength(len(inner)+content)...), inner...)
	}
	var heads [][]byte
	total, pads := 1, 0 // the innermost OID content is one 0x01 arc; padding arcs are 0x01 too
	for {
		var h []byte
		pad := 0
		for ; pad < 1024; pad++ {
			if h = header(total + pad); review5ArcsOK(append(append([]byte{}, h...), 0x30)) {
				break
			}
		}
		if pad == 1024 || total+pad+len(h) > size {
			break
		}
		heads = append(heads, h)
		total += pad + len(h)
		pads += pad
	}
	out := make([]byte, 0, total)
	for i := len(heads) - 1; i >= 0; i-- {
		out = append(out, heads[i]...)
	}
	out = append(out, 0x01)
	return append(out, bytes.Repeat([]byte{0x01}, pads)...)
}

// R5-H2: derKeyInside runs the strict parsers of keys.go at every 0x30 of the bytes outside PEM
// blocks, and isPKCS8 (like isEncryptedPKCS8 and isPKCS12) read a whole OBJECT IDENTIFIER, which
// cryptobyte decodes into a slice of len+1 ints. Nested PKCS#8-shaped headers made every level's
// OID the rest of the input: 64 KiB cost 0.4 s, 256 KiB 5.9 s, 1 MiB 87 s (measured). No PEM
// marker is needed, so a plain .der upload did it.
func TestReview5_ContainsPrivateKeyQuadraticOnNestedOIDs(t *testing.T) {
	data := review5NestedOIDs(PortalMaxBytes)
	if len(data) < PortalMaxBytes-4096 {
		t.Fatalf("built only %d bytes", len(data))
	}
	checkTime(t, data)
}

// Inputs without PEM markers or nested OIDs stay fast at the portal's 1 MiB limit.
func TestReview5Props_LinearInputs(t *testing.T) {
	random := make([]byte, PortalMaxBytes)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"random":         random,
		"tiny sequences": bytes.Repeat([]byte{0x30, 0x03, 0x02, 0x01, 0x00}, PortalMaxBytes/5),
		"one base64 run": bytes.Repeat([]byte("QUFB\n"), PortalMaxBytes/5),
	} {
		t.Run(name, func(t *testing.T) { checkTime(t, data) })
	}
}
