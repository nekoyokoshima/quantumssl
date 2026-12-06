package rules

import (
	_ "embed"
	"errors"
	"fmt"
	"slices"
)

//go:embed tls_clients.yaml
var embeddedTLSClients []byte

// TLS client view IDs (tls_clients.yaml; DECISIONS D-085).
const (
	ClientMLDSA  = "ml-dsa"
	ClientChrome = "chrome"
)

// TLSClient is a client's signature_algorithms list, with its provenance.
type TLSClient struct {
	ID                  string   `yaml:"id"`
	Title               string   `yaml:"title"`
	SignatureAlgorithms []uint16 `yaml:"signature_algorithms"`
	// ChromiumCommit and MLDSADefaultSince are set for browser entries.
	ChromiumCommit    string   `yaml:"chromium_commit"`
	MLDSADefaultSince string   `yaml:"mldsa_default_since"`
	Source            []string `yaml:"source"`
}

type tlsClientFile struct {
	Clients []TLSClient `yaml:"tls_clients"`
}

// LoadTLSClients replaces the rules' client views with a parsed document (the embedded
// tls_clients.yaml is loaded by Load).
func (r *Rules) LoadTLSClients(data []byte) error {
	var f tlsClientFile
	if err := strictDecode(data, &f); err != nil {
		return fmt.Errorf("tls_clients: decode: %w", err)
	}
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf("tls_clients/"+format, a...)) }
	seen := map[string]bool{}
	for _, c := range f.Clients {
		if c.ID == "" || seen[c.ID] {
			add("missing or duplicate id %q", c.ID)
		}
		seen[c.ID] = true
		if len(c.SignatureAlgorithms) == 0 || c.Title == "" {
			add("%s: title and signature_algorithms are required", c.ID)
		}
		r.checkSources("tls_clients/"+c.ID, c.Source, add)
	}
	for _, id := range []string{ClientMLDSA, ClientChrome} {
		if !seen[id] {
			add("%s: missing (the TLS probe needs it, D-085)", id)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	r.tlsClients = f.Clients
	return nil
}

// TLSClient returns a client view by ID.
func (r *Rules) TLSClient(id string) (TLSClient, bool) {
	i := slices.IndexFunc(r.tlsClients, func(c TLSClient) bool { return c.ID == id })
	if i < 0 {
		return TLSClient{}, false
	}
	return r.tlsClients[i], true
}
