package server

import (
	"net/http"
	"net/netip"
	"strings"
)

// clientIP is the address of the client (plan §12; D-101, whole-server review M1). It trusts
// X-Forwarded-For by position, never by range:
//   - a peer outside trusted (the direct reverse proxy) is the client itself;
//   - otherwise the last entry is the one the direct peer appended;
//   - with an edge (Cloudflare's ranges), that last entry must be an edge address, and the client
//     is the one entry to its left, whatever its range (a Cloudflare Worker is a client, not a
//     proxy); a last entry outside the edge means the request bypassed the edge, and that
//     entry, the sender's own address, is the client.
//
// Entries further left were written by the client and are never used. A malformed or missing
// entry falls back to the nearest trusted address (a shared bucket, never a forged one).
func clientIP(r *http.Request, trusted, edge []netip.Prefix) netip.Addr {
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	peer := remote.Addr().WithZone("").Unmap()
	if !inPrefixes(peer, trusted) {
		return peer
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	if len(hops) == 0 {
		return peer
	}
	last, ok := parseHop(hops[len(hops)-1])
	if !ok {
		return peer
	}
	if len(edge) == 0 || !inPrefixes(last, edge) {
		return last
	}
	if len(hops) < 2 {
		return last
	}
	visitor, ok := parseHop(hops[len(hops)-2])
	if !ok {
		return last
	}
	return visitor
}

// clientIP is the request's client address with the configured proxies.
func (s *Server) clientIP(r *http.Request) netip.Addr {
	return clientIP(r, s.cfg.TrustedProxies, s.cfg.TrustedEdge)
}

// parseHop reads one X-Forwarded-For entry: an address, optionally bracketed or with a port.
func parseHop(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().WithZone("").Unmap(), true
	}
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.WithZone("").Unmap(), true
}

// isHTTPS reports whether the client's connection is HTTPS: TLS on this connection, or
// X-Forwarded-Proto: https from a trusted proxy (G10). The last value counts (the nearest proxy).
func isHTTPS(r *http.Request, trusted []netip.Prefix) bool {
	if r.TLS != nil {
		return true
	}
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !inPrefixes(remote.Addr().WithZone("").Unmap(), trusted) {
		return false
	}
	vals := r.Header.Values("X-Forwarded-Proto")
	if len(vals) == 0 {
		return false
	}
	parts := strings.Split(vals[len(vals)-1], ",")
	return strings.EqualFold(strings.TrimSpace(parts[len(parts)-1]), "https")
}

func inPrefixes(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// truncatedIP is the stored form of an anonymous client's address (§9.7, G24): IPv4 /24, IPv6
// /48, written as a prefix. An invalid address gives "".
func truncatedIP(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// rateKey is the rate-limit key of a client address (G23): IPv4 by address, IPv6 by its /64.
func rateKey(a netip.Addr) string {
	if !a.IsValid() {
		return "invalid"
	}
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// rateKey48 is the wider key of an anonymous client (D-101, review M2): an IPv6 address's /48;
// an IPv4 address is its own key.
func rateKey48(a netip.Addr) string {
	if !a.IsValid() {
		return "invalid"
	}
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(48)
	return p.String()
}
