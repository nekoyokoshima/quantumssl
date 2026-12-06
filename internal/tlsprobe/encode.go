package tlsprobe

import (
	"encoding/json"
	"fmt"
)

// probeVersion is the version of the stored probe encoding (plan §4 step 8, G16).
const probeVersion = 1

// storedProbe is a Result as the portal stores it (scans.probe_json): the report JSON loses the
// chains' DER and an unexported field, so they are carried here explicitly. It contains the
// target's address and is never served (A2).
type storedProbe struct {
	Version      int        `json:"v"`
	Result       *Result    `json:"result"`
	Chain        [][]byte   `json:"chain,omitempty"`
	Chains       [][][]byte `json:"chains,omitempty"`
	BrowserTried bool       `json:"browser_tried,omitempty"`
}

// EncodeProbe encodes a probe result for storage, so that DecodeProbe gives a Result that
// grades exactly like the original (a derived scan, G16).
func EncodeProbe(r *Result) ([]byte, error) {
	sp := storedProbe{Version: probeVersion, Result: r, Chain: r.Chain, BrowserTried: r.browserTried}
	for _, c := range r.Chains {
		sp.Chains = append(sp.Chains, c.Chain)
	}
	return json.Marshal(sp)
}

// DecodeProbe decodes EncodeProbe's output.
func DecodeProbe(b []byte) (*Result, error) {
	var sp storedProbe
	if err := json.Unmarshal(b, &sp); err != nil {
		return nil, fmt.Errorf("tlsprobe: stored probe: %w", err)
	}
	switch {
	case sp.Version != probeVersion:
		return nil, fmt.Errorf("tlsprobe: stored probe version %d, want %d", sp.Version, probeVersion)
	case sp.Result == nil:
		return nil, fmt.Errorf("tlsprobe: stored probe without a result")
	case len(sp.Chains) != len(sp.Result.Chains):
		return nil, fmt.Errorf("tlsprobe: stored probe has %d chains for %d views", len(sp.Chains), len(sp.Result.Chains))
	}
	r := sp.Result
	r.Chain, r.browserTried = sp.Chain, sp.BrowserTried
	for i := range r.Chains {
		r.Chains[i].Chain = sp.Chains[i]
	}
	return r, nil
}
