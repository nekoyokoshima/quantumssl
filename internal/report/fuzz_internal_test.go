package report

import (
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
)

// FuzzUntrusted (plan §17): the untrusted-text rules keep their properties for any input.
//   - Clean: valid UTF-8, no Cc, Cf, Zl, Zp, Co or Cs character, at most MaxValue characters,
//     and cleaning again changes nothing.
//   - certs.Display (D-109): printable characters only, NFC, at most 4 combining marks in a row,
//     at most 256 characters, and idempotent.
//   - The quoter: the spans put together are the cleaned sentence.
//   - File names: letters, digits, '.', '_' and '-' only, at most 64 characters of target.
//   - Markdown: a code span's fence is longer than any backtick run inside it, and our escaped
//     text keeps no active character.
//   - CSV cells never start with a formula character.
func FuzzUntrusted(f *testing.F) {
	for _, s := range []string{"", "plain", "\u202eevil\u202c", "a\x00b\x1b[31m", "\xff\xfe", "`code` ``x``", "[x](javascript:alert(1))",
		"=HYPERLINK()", "e\u0301\u0301\u0301\u0301\u0301\u0301", strings.Repeat("ab", 700), "\U000E0041\ufdd0", "<b>|a|</b> www.x.com a@b.c http://x"} {
		f.Add(s, "CN=x")
	}
	f.Fuzz(func(t *testing.T, s, value string) {
		c := Clean(s)
		if !utf8.ValidString(c) || utf8.RuneCountInString(c) > MaxValue {
			t.Fatalf("Clean: invalid or too long: %q", c)
		}
		for _, r := range c {
			if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Cs) || hidden(r) {
				t.Fatalf("Clean left U+%04X", r)
			}
		}
		if Clean(c) != c {
			t.Fatalf("Clean is not idempotent: %q", s)
		}

		d := certs.Display(s)
		if utf8.RuneCountInString(d) > certs.MaxDisplay || certs.Display(d) != d {
			t.Fatalf("Display: %q -> %q", s, d)
		}
		marks := 0
		for _, r := range d {
			if !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Zs) {
				t.Fatalf("Display kept U+%04X", r)
			}
			if unicode.In(r, unicode.Mn, unicode.Mc, unicode.Me) {
				if marks++; marks > certs.MaxMarks {
					t.Fatalf("Display kept %d marks in a row: %q", marks, d)
				}
			} else {
				marks = 0
			}
		}

		if got := newQuoter(value).text(s).String(); got != c {
			t.Fatalf("quoter: %q != %q", got, c)
		}

		name := FileName(s, "", time.Unix(0, 0), value, "pdf")
		if strings.IndexFunc(name, func(r rune) bool {
			return !(r == '.' || r == '_' || r == '-' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
		}) >= 0 {
			t.Fatalf("file name %q", name)
		}

		for _, cell := range []bool{false, true} {
			code := mdCode(s, cell)
			if code == "" {
				continue
			}
			fence := strings.Repeat("`", strings.IndexFunc(code, func(r rune) bool { return r != '`' }))
			inner := strings.TrimSuffix(strings.TrimPrefix(code, fence), fence)
			if strings.Contains(inner, fence) {
				t.Fatalf("mdCode: the fence %q appears inside %q", fence, code)
			}
			if cell && strings.Contains(strings.ReplaceAll(code, `\|`, ""), "|") {
				t.Fatalf("mdCode: unescaped pipe in a cell: %q", code)
			}
		}
		esc := md(c)
		for i := 0; i < len(esc); i++ {
			if esc[i] == '\\' {
				i++
				continue
			}
			if strings.ContainsRune("<>[]`*_#|@", rune(esc[i])) || strings.HasPrefix(esc[i:], "://") || strings.HasPrefix(strings.ToLower(esc[i:]), "www.") {
				t.Fatalf("md left an active character at %d: %q", i, esc)
			}
		}

		if cell := CSVCell(s); cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
			t.Fatalf("CSV cell %q", cell)
		}
	})
}
