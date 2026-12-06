package report

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
)

// Untrusted text (docs/plans/phase-3b.md §7.2). Every value that comes from a scanned server, an
// uploaded certificate or a stored report is untrusted. Clean normalises it the same way for
// every format before the format's own escaping: it is valid UTF-8, holds no control or
// invisible character (they become a visible "[U+202E]"), and is at most MaxValue characters.

// MaxValue is the longest value a report prints, in characters.
const MaxValue = 1024

// Untrusted marks a value from a scanned server, an uploaded certificate or a stored report. It
// has already been through Clean; renderers print it with their untrusted escaping (HTML: in a
// <bdi>; Markdown: a code span).
type Untrusted string

// Clean normalises an untrusted value (plan §7.2). The result is at most MaxValue characters,
// escapes included, so cleaning it again changes nothing.
func Clean(s string) string {
	if isClean(s) {
		return s
	}
	const reserve = 32 // room for "… [N more characters]"
	var b strings.Builder
	n := 0                // characters written
	for i, r := range s { // range yields U+FFFD for invalid UTF-8
		piece := string(r)
		if hidden(r) {
			piece = fmt.Sprintf("[U+%04X]", r)
		}
		pn := utf8.RuneCountInString(piece)
		if n+pn > MaxValue-reserve && utf8.RuneCountInString(s[i:]) > 1 || n+pn > MaxValue {
			fmt.Fprintf(&b, "… [%d more characters]", utf8.RuneCountInString(s[i:]))
			break
		}
		b.WriteString(piece)
		n += pn
	}
	return b.String()
}

// isClean is Clean's fast path: short, valid and nothing to escape.
func isClean(s string) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > MaxValue {
		return false
	}
	for _, r := range s {
		if hidden(r) {
			return false
		}
	}
	return true
}

// hidden reports whether r would be invisible or change how text around it is shown: control
// characters (C0, DEL, C1, so terminal escape sequences too), format characters (bidi overrides
// and isolates, zero-width characters, soft hyphen, tag characters), line and paragraph
// separators, private use, surrogates and noncharacters.
func hidden(r rune) bool {
	switch {
	case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Cs):
		return true
	case r >= 0xFDD0 && r <= 0xFDEF, r&0xFFFE == 0xFFFE: // noncharacters
		return true
	case certs.Invisible(r): // default-ignorable letters and marks, variation selectors (review 4, R4-L2)
		return true
	}
	return false
}

// cleanReport returns a copy of r with every string passed through Clean. It is what the text,
// Markdown, HTML and PDF writers render; JSON stays the report as it is.
func cleanReport(r *Report) (*Report, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var out Report
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	cleanValue(reflect.ValueOf(&out).Elem())
	return &out, nil
}

func cleanValue(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() {
			v.SetString(Clean(v.String()))
		}
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			cleanValue(v.Elem())
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				cleanValue(v.Field(i))
			}
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			cleanValue(v.Index(i))
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			e := reflect.New(v.Type().Elem()).Elem()
			e.Set(v.MapIndex(k))
			cleanValue(e)
			v.SetMapIndex(k, e)
		}
	}
}

// mdCode prints an untrusted value as a Markdown code span: the backtick fence is longer than any
// backtick run inside, so no Markdown, HTML, link or autolink syntax in it is active. In a table
// cell every "|" is escaped as well (GitHub-flavoured tables split on it even inside code).
func mdCode(s string, cell bool) string {
	s = strings.ReplaceAll(Clean(s), "\n", " ")
	if s == "" {
		return ""
	}
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	// A space on both sides when the value starts or ends with a backtick or a space, as
	// CommonMark strips one space from each side.
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") || strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") {
		s = " " + s + " "
	}
	out := fence + s + fence
	if cell {
		out = strings.ReplaceAll(out, "|", `\|`)
	}
	return out
}

// CSVCell protects a CSV value against formula injection: a value that starts with =, +, -, @,
// a tab or a carriage return gets a leading apostrophe. encoding/csv does the quoting.
func CSVCell(s string) string {
	s = Clean(s)
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// fileSafe keeps letters, digits, '.', '_' and '-', replaces anything else with '_', and cuts the
// result to max bytes (SPEC §9.6 file names).
func fileSafe(s string, max int) string {
	var b strings.Builder
	for _, c := range s {
		if b.Len() >= max {
			break
		}
		switch {
		case c == '.' || c == '_' || c == '-', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			b.WriteRune(c)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

// Text is a sentence of our own words that may quote untrusted values, such as "ECDSA P-384
// (CN=example.com)" or "unknown CA: root CN=Evil is not a trust anchor" (owner's review of the
// G43 goldens). The quoted values are the spans marked Untrusted; renderers escape only those as
// untrusted (Markdown: code spans; HTML: <bdi>) and print the rest as our own text.
type Text []Span

// Span is a piece of a Text.
type Span struct {
	S         string
	Untrusted bool
}

// String is the whole sentence.
func (t Text) String() string {
	var b strings.Builder
	for _, s := range t {
		b.WriteString(s.S)
	}
	return b.String()
}

// Empty reports whether the sentence has no text.
func (t Text) Empty() bool { return len(t) == 0 }

// plain is our own text as a Text.
func plain(s string) Text {
	if s == "" {
		return nil
	}
	return Text{{S: s}}
}

// minQuoted is the shortest value the quoter looks for, in characters. Shorter values cannot
// form a link, an autolink or markup on their own, and are escaped as text.
const minQuoted = 3

// quoter finds the untrusted values of one report item (certificate fields, SANs, URLs, the
// target, SNI, address and input name) inside our sentences. Values are matched longest first
// and only on word boundaries, so a SAN "roots" does not split "test roots".
type quoter struct{ values []string }

func newQuoter(values ...string) *quoter {
	q := &quoter{}
	seen := map[string]bool{}
	for _, v := range values {
		v = Clean(v)
		if utf8.RuneCountInString(v) >= minQuoted && !seen[v] {
			seen[v] = true
			q.values = append(q.values, v)
		}
	}
	sort.SliceStable(q.values, func(i, j int) bool { return len(q.values[i]) > len(q.values[j]) })
	return q
}

// text splits one sentence into our text and the untrusted values it quotes.
func (q *quoter) text(s string) Text {
	s = Clean(s)
	if s == "" {
		return nil
	}
	var out Text
	ours := 0 // start of the pending run of our own text
	for i := 0; i < len(s); {
		v := q.at(s, i)
		if v == "" {
			_, n := utf8.DecodeRuneInString(s[i:])
			i += n
			continue
		}
		if ours < i {
			out = append(out, Span{S: s[ours:i]})
		}
		out = append(out, Span{S: v, Untrusted: true})
		i += len(v)
		ours = i
	}
	if ours < len(s) {
		out = append(out, Span{S: s[ours:]})
	}
	return out
}

// at returns the longest value that starts at s[i:] on word boundaries, or "".
func (q *quoter) at(s string, i int) string {
	for _, v := range q.values {
		if !strings.HasPrefix(s[i:], v) {
			continue
		}
		before, _ := utf8.DecodeLastRuneInString(s[:i])
		after, _ := utf8.DecodeRuneInString(s[i+len(v):])
		first, _ := utf8.DecodeRuneInString(v)
		last, _ := utf8.DecodeLastRuneInString(v)
		if i > 0 && word(before) && word(first) || i+len(v) < len(s) && word(after) && word(last) {
			continue
		}
		return v
	}
	return ""
}

func word(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }
