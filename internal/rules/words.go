package rules

import "strings"

// Words for reports and pages (owner's review of the G43 goldens, 5 December 2026): no report
// shows an internal code. Statuses, categories and protocol identifiers are printed as words;
// the codes stay in the JSON fields that carry them as data.

// Word is a status as a word: "Pass", "Interim", "Post-quantum, not in profile", … (never a
// symbol, G28).
func (s Status) Word() string {
	switch s {
	case Pass:
		return "Pass"
	case Interim:
		return "Interim"
	case PQCNonProfile:
		return "Post-quantum, not in profile"
	case Weak:
		return "Weak"
	case Unknown:
		return "Unknown"
	case NotApplicable:
		return "Not applicable"
	}
	return string(s)
}

// categoryNames are the finding and score categories in words.
var categoryNames = map[string]string{
	"protocol":         "Protocol",
	"key_exchange":     "Key exchange",
	"cipher":           "Cipher",
	"authentication":   "Authentication",
	"early_data":       "Early data (0-RTT)",
	"leaf_key":         "Leaf key",
	"intermediate_key": "Intermediate key",
	"root_key":         "Root key",
	"signature":        "Signature",
	"trust":            "Trust",
	"browser_trust":    "Browser trust",
	"revocation_info":  "Revocation information",
}

// CategoryName is a category in words ("Key exchange"). An unknown category is shown with its
// underscores as spaces and a capital first letter.
func CategoryName(c string) string {
	if n, ok := categoryNames[c]; ok {
		return n
	}
	n := strings.ReplaceAll(c, "_", " ")
	if n == "" {
		return n
	}
	return strings.ToUpper(n[:1]) + n[1:]
}

// protocolNames are the protocol identifiers of rules.yaml in words.
var protocolNames = map[string]string{
	"ssl2": "SSL 2.0", "ssl3": "SSL 3.0",
	"tls1.0": "TLS 1.0", "tls1.1": "TLS 1.1", "tls1.2": "TLS 1.2", "tls1.3": "TLS 1.3",
}

// ProtocolName is a protocol identifier in words ("TLS 1.2"); anything else is returned as it is.
func ProtocolName(id string) string {
	if n, ok := protocolNames[id]; ok {
		return n
	}
	return id
}

// ItemName is a finding's item as shown: protocol identifiers in words, everything else as it is.
func ItemName(category, item string) string {
	if category == "protocol" {
		return ProtocolName(item)
	}
	return item
}

// ProfileName is a profile's display name ("CNSA 2.0", "NIST").
func ProfileName(p Profile) string {
	switch p {
	case CNSA2:
		return "CNSA 2.0"
	case NIST:
		return "NIST"
	}
	return string(p)
}
