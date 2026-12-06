package report

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// Public mode shows no internal references (owner's instruction, D-099): no spec/ or docs/
// paths, no decision (D-NNN) or question (Q-N) IDs, no "rating guide" or DECISIONS references,
// no library paths, and no internal formula names. Public sources (NSA PP-26-4956, NIST IR 8547,
// RFCs, Chrome, CCADB, the CNSA 2.0 FAQ and TLS profile) stay. Only rationale fields are
// rewritten, never certificate data, so a subject such as "CN=D-123 Corp" is left alone.

// publicTextKeys are the JSON fields whose values are rationale text (strings or string lists).
var publicTextKeys = map[string]bool{
	// "summary" and "text" (a remedy's sentence) since Phase 3d (review 6, R6-I1).
	"summary": true, "text": true,
	"reason": true, "detail": true, "note": true, "notes": true, "caveat": true, "disclaimer": true,
	"poam": true, "aplus_blockers": true, "input_notes": true, "early_data_note": true, "title": true,
}

// internalSource matches a source entry that is an internal document.
var internalSource = regexp.MustCompile(`(?i)^(spec/|docs/|decisions\b|D-\d{3}\b|Q-\d+\b|rating guide)|\.md\b|go\.sum|golang\.org/|github\.com/`)

var internalRefs = []*regexp.Regexp{
	// a parenthetical that names an internal document: "(DECISIONS D-083)", "(rating guide R15)".
	// The guides cited by name ("QuantumSSL rating guide §5") stay (PublicText protects them).
	regexp.MustCompile(`\s*\([^()]*?(?:DECISIONS|rating guide|spec/|docs/)[^()]*\)`),
	// a parenthetical of decision or question IDs only: "(D-052)", "(D-012, D-022)", "(Q-6)"
	regexp.MustCompile(`\s*\(\s*(?:[DQ]-\d+)(?:\s*[,;]\s*[DQ]-\d+)*\s*\)`),
	// "using spec/pqc-rating-guide.md" in the disclaimer
	regexp.MustCompile(`\s+using\s+(?:spec|docs)/\S+?\.md`),
	// a leading "D-012. " or "D-012: "
	regexp.MustCompile(`^D-\d{3}[.:]\s*`),
	// "; Q-6" or a trailing "Q-6"
	regexp.MustCompile(`(?:[;,]\s*|^)Q-\d+\b\.?`),
	// a bare "D-NNN" left after a separator
	regexp.MustCompile(`(?:[;,]\s*)\bD-\d{3}\b`),
}

// publicMethods maps the category scoring methods to text (rating.yaml method names).
var publicMethods = map[string]string{
	"best_plus_worst_over_2":                "(best + worst) / 2",
	"min_of_leaf_key_and_weakest_signature": "lowest of leaf key and weakest signature",
}

// namedGuides are the guides as pages and reports cite them (owner's first-look review, 6
// December 2026); PublicText keeps them while it strips bare "rating guide" references.
var namedGuides = strings.NewReplacer("QuantumSSL rating guide", "\x00QG\x00", "SSL Labs rating guide", "\x00SG\x00")
var restoreGuides = strings.NewReplacer("\x00QG\x00", "QuantumSSL rating guide", "\x00SG\x00", "SSL Labs rating guide")

// PublicText removes internal references from one rationale text.
func PublicText(s string) string {
	s = namedGuides.Replace(s)
	for _, re := range internalRefs {
		s = re.ReplaceAllString(s, "")
	}
	s = restoreGuides.Replace(s)
	s = strings.TrimSpace(strings.ReplaceAll(s, "  ", " "))
	s = strings.ReplaceAll(s, " .", ".")
	s = strings.ReplaceAll(s, " ;", ";")
	return s
}

// PublicSources drops internal documents from a source list.
func PublicSources(src []string) []string {
	out := []string{}
	for _, s := range src {
		if !internalSource.MatchString(strings.TrimSpace(s)) {
			out = append(out, s)
		}
	}
	return out
}

// PublicJSON rewrites a report (or any JSON holding report items) for public mode: rationale
// texts lose internal references, source lists lose internal documents, and scoring methods
// become words.
func PublicJSON(b []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber() // keep scores exact
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	v = publicValue("", v)
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(out.Bytes(), "\n"), nil
}

func publicValue(key string, v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = publicValue(k, e)
		}
		return x
	case []any:
		if key == "sources" || key == "source" {
			var src []string
			for _, e := range x {
				if s, ok := e.(string); ok {
					src = append(src, s)
				}
			}
			out := []any{}
			for _, s := range PublicSources(src) {
				out = append(out, s)
			}
			return out
		}
		for i, e := range x {
			x[i] = publicValue(key, e)
		}
		return x
	case string:
		switch {
		case key == "method":
			if m, ok := publicMethods[x]; ok {
				return m
			}
			if strings.Contains(x, "_") {
				return ""
			}
		case publicTextKeys[key]:
			return PublicText(x)
		}
	}
	return v
}
