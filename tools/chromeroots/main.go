// Command chromeroots refreshes internal/certs/chrome_root_store.pem, the pinned Chrome Root
// Store snapshot that QuantumSSL uses only to tell public from private trust anchors for rating
// guide R15 (DECISIONS D-084). It downloads root_store.textproto and root_store.certs from the
// Chromium source at one pinned commit, checks that every trust anchor in the textproto has
// exactly one certificate (matched by SHA-256 of its DER), and writes the certificates with
// their provenance.
//
// Usage (from the repository root):
//
//	go run -C tools ./chromeroots -commit <chromium commit> -out ../internal/certs/chrome_root_store.pem
//
// It needs network access; tests never run it.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

const base = "https://chromium.googlesource.com/chromium/src/+/%s/net/data/ssl/chrome_root_store/%s?format=TEXT"

var (
	commitRE  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	hashRE    = regexp.MustCompile(`(?m)^\s*sha256_hex:\s*"([0-9a-f]{64})"`)
	versionRE = regexp.MustCompile(`(?m)^version_major:\s*(\d+)`)
)

func fetch(c *http.Client, commit, file string) []byte {
	url := fmt.Sprintf(base, commit, file)
	resp, err := c.Get(url) // #nosec G107 -- fixed host; commit validated as 40 hex digits
	if err != nil {
		log.Fatalf("%s: %v", file, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("%s: HTTP %s", file, resp.Status)
	}
	b64, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		log.Fatalf("%s: %v", file, err)
	}
	raw, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(b64)))
	if err != nil {
		log.Fatalf("%s: base64: %v", file, err)
	}
	return raw
}

// tlsAnchors returns the SHA-256 of every certificate Chrome trusts for TLS: each top-level
// trust_anchors block, and each additional_certs block with tls_trust_anchor: true (trusted
// intermediates). Other additional_certs (EU trusted list entries) are not TLS anchors.
func tlsAnchors(tp []byte) map[string]string {
	out := map[string]string{}
	var kind, hash string
	tls := false
	for _, line := range strings.Split(string(tp), "\n") {
		switch {
		case line == "trust_anchors {" || line == "additional_certs {":
			kind, hash, tls = strings.TrimSuffix(line, " {"), "", line == "trust_anchors {"
		case line == "}" && kind != "":
			if hash != "" && tls {
				out[hash] = kind
			}
			kind = ""
		case kind != "":
			if m := hashRE.FindStringSubmatch(line); m != nil {
				hash = m[1]
			}
			if strings.TrimSpace(line) == "tls_trust_anchor: true" {
				tls = true
			}
		}
	}
	return out
}

func main() {
	commit := flag.String("commit", "", "Chromium commit (40 hex digits)")
	out := flag.String("out", "", "output file")
	flag.Parse()
	if !commitRE.MatchString(*commit) || *out == "" {
		log.Fatal("usage: chromeroots -commit <40-hex chromium commit> -out <file>")
	}
	c := &http.Client{Timeout: 60 * time.Second}
	tp := fetch(c, *commit, "root_store.textproto")
	certs := fetch(c, *commit, "root_store.certs")
	extra := fetch(c, *commit, "additional.certs")

	want := tlsAnchors(tp)
	if len(want) == 0 {
		log.Fatal("no trust anchors found in root_store.textproto")
	}
	ver := "?"
	if m := versionRE.FindSubmatch(tp); m != nil {
		ver = string(m[1])
	}
	got := map[string][]byte{}
	rest := append(append(append([]byte{}, certs...), '\n'), extra...) // root_store.certs has no final newline
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		sum := sha256.Sum256(blk.Bytes)
		got[hex.EncodeToString(sum[:])] = blk.Bytes
	}
	for h := range want {
		if got[h] == nil {
			log.Fatalf("trust anchor %s has no certificate in root_store.certs or additional.certs", h)
		}
	}
	var ids []string
	for h := range want {
		ids = append(ids, h)
	}
	sort.Strings(ids)
	tpSum, certsSum, extraSum := sha256.Sum256(tp), sha256.Sum256(certs), sha256.Sum256(extra)

	var b strings.Builder
	fmt.Fprintf(&b, "# Chrome Root Store snapshot for QuantumSSL. Used ONLY to tell public from private trust anchors\n")
	fmt.Fprintf(&b, "# for rating guide R15 (Chrome's ECDSA P-256 CA distrust); never used to validate chains.\n")
	fmt.Fprintf(&b, "# Source: https://chromium.googlesource.com/chromium/src/+/%s/net/data/ssl/chrome_root_store/\n", *commit)
	fmt.Fprintf(&b, "# root_store.textproto version_major %s, sha256 %x\n", ver, tpSum)
	fmt.Fprintf(&b, "# root_store.certs sha256 %x; additional.certs sha256 %x\n", certsSum, extraSum)
	fmt.Fprintf(&b, "# Fetched %s. %d TLS trust anchors (trust_anchors, and additional_certs with tls_trust_anchor).\n", time.Now().UTC().Format(time.DateOnly), len(ids))
	fmt.Fprintf(&b, "# Refresh: go run -C tools ./chromeroots -commit <chromium commit> -out ../internal/certs/chrome_root_store.pem\n")
	for _, h := range ids {
		fmt.Fprintf(&b, "\n# sha256 %s %s\n", h, want[h])
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: got[h]}))
	}
	if err := os.WriteFile(*out, []byte(b.String()), 0o644); err != nil { // #nosec G306 -- public certificates
		log.Fatal(err)
	}
	fmt.Printf("wrote %d Chrome Root Store anchors (version_major %s) to %s\n", len(ids), ver, *out)
}
