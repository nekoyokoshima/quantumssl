package certs

import (
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// Display text of certificate fields (DECISIONS D-109, owner's answer to the D-106 finding).
//
// Subject and issuer names, SANs, URLs and parser notes are shown to people, so they keep
// printable Unicode: letters, marks, numbers, punctuation, symbols and spaces, NFC-normalised.
// Control and format characters (bidi overrides and isolates, zero-width characters), private use,
// surrogates, unassigned code points and the invisible letters and marks of Invisible are dropped, at most MaxMarks combining marks follow one
// base character, and each field is cut at MaxDisplay characters with "…".
//
// The display string is for people only. Chain building, signature checks, host name matching
// and every rating check use the raw certificate (raw subject and issuer bytes, crypto/x509's
// parsed names), never this string.

// MaxDisplay is the longest displayed field, in characters, the "…" included.
const MaxDisplay = 256

// MaxMarks is the most combining marks kept after one base character.
const MaxMarks = 4

// Display returns the display form of one untrusted certificate field.
func Display(s string) string {
	var b strings.Builder
	for _, r := range s { // invalid UTF-8 ranges as U+FFFD, a symbol, kept
		if printable(r) {
			b.WriteRune(r)
		}
	}
	var kept []rune
	marks := 0
	for _, r := range norm.NFC.String(b.String()) {
		if unicode.In(r, unicode.Mn, unicode.Mc, unicode.Me) {
			if marks++; marks > MaxMarks {
				continue
			}
		} else {
			marks = 0
		}
		kept = append(kept, r)
	}
	kept = []rune(norm.NFC.String(string(kept))) // dropping a mark can let the rest compose
	if len(kept) > MaxDisplay {
		return string(kept[:MaxDisplay-1]) + "…"
	}
	return string(kept)
}

// Invisible reports whether r draws nothing although it is a letter or a mark (review 4, R4-L2):
// Unicode's Other_Default_Ignorable_Code_Point (U+034F combining grapheme joiner, the Hangul
// fillers U+115F, U+1160, U+3164 and U+FFA0, Khmer U+17B4 and U+17B5) and Variation_Selector
// (U+180B-U+180D, U+180F, U+FE00-U+FE0F, U+E0100-U+E01EF), plus the owner's list: U+180E and the
// tag characters U+E0000-U+E007F. A name followed by one looks the same as the name alone.
func Invisible(r rune) bool {
	switch {
	case r == 0x180E, r >= 0xE0000 && r <= 0xE007F:
		return true
	}
	return unicode.In(r, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// printable keeps letters, marks, numbers, punctuation, symbols and space separators. Everything
// else goes: Cc, Cf (bidi controls, zero-width characters, tag characters), Co, Cs, Zl, Zp and
// unassigned code points (in no category, so noncharacters too).
func printable(r rune) bool {
	return unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Zs) && !Invisible(r)
}
