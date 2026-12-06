package certs

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/pem"
	"strings"
	"sync"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
)

// chromeRootStorePEM is the pinned Chrome Root Store snapshot (Chromium root_store.textproto
// trust_anchors plus additional_certs with tls_trust_anchor), refreshed with tools/chromeroots
// (DECISIONS D-084). It is used ONLY to tell public from private anchors for rating guide R15;
// chains are never validated against it.
//
//go:embed chrome_root_store.pem
var chromeRootStorePEM []byte

// ChromeRootStoreLabel names the snapshot in reports.
const ChromeRootStoreLabel = "Chrome Root Store (pinned Chromium snapshot)"

// crsIndex identifies a certificate by subject and public key, so a re-encoded or re-issued
// copy of an anchor (same name and key) still matches.
type crsIndex struct {
	keys    map[[32]byte]bool
	version string // the snapshot's Chromium commit
}

func identity(rawSubject, spkiKey []byte) [32]byte {
	h := sha256.New()
	h.Write(rawSubject)
	h.Write([]byte{0})
	h.Write(spkiKey)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

var loadCRS = sync.OnceValue(func() crsIndex { return parseCRS(chromeRootStorePEM) })

func parseCRS(data []byte) crsIndex {
	idx := crsIndex{keys: map[[32]byte]bool{}}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		if line, ok := strings.CutPrefix(sc.Text(), "# Source: https://chromium.googlesource.com/chromium/src/+/"); ok {
			idx.version, _, _ = strings.Cut(line, "/")
			break
		}
	}
	rest := data
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		rw, err := parseRaw(blk.Bytes)
		if err != nil {
			continue
		}
		idx.keys[identity(rw.rawSubject, rw.keyBits)] = true
	}
	return idx
}

// InChromeRootStore reports whether a certificate (same subject and public key) is a TLS trust
// anchor in the pinned Chrome Root Store snapshot.
func InChromeRootStore(c *Cert) bool {
	return loadCRS().keys[identity(c.rawSubject, c.spkiKey)]
}

// ChromeRootStoreSize returns the number of anchors in the snapshot and its Chromium commit.
func ChromeRootStoreSize() (int, string) {
	idx := loadCRS()
	return len(idx.keys), idx.version
}

// anchorKind classifies the validated chain for rating guide R15: public when any CA
// certificate in it is a Chrome Root Store TLS anchor; private when the chain ends at a known
// root or anchor that is not; unknown when the top of the chain is not known.
func (a *Assessment) anchorKind() rating.AnchorKind {
	if len(a.Chain) < 2 && !(len(a.Chain) == 1 && a.Chain[0].IsCA) {
		return rating.AnchorUnknown
	}
	for _, c := range a.Chain {
		if c.IsCA && InChromeRootStore(c) {
			return rating.AnchorPublic
		}
	}
	if a.RootKnown || a.TrustAnchor != "" {
		return rating.AnchorPrivate
	}
	return rating.AnchorUnknown
}
