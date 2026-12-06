package report

import "fmt"

// In tests a substituted glyph is a failure: escapeFor must have replaced every character the
// font cannot draw (plan §8).
func init() {
	pdfGlyphMiss = func(r rune) { panic(fmt.Sprintf("gopdf substituted U+%04X: escapeFor missed it", r)) }
}

// EscapeFor exposes escapeFor for the coverage tests.
func EscapeFor(font, s string) string {
	fs, err := loadFonts()
	if err != nil {
		panic(err)
	}
	return escapeFor(fs[font], s)
}

// Font names for the coverage tests.
const (
	FontSans = fontSans
	FontMono = fontMono
)

// LockupSVG is the inline logo of the HTML report (plan 3c §10.1).
var LockupSVG = lockupSVG

// MarkGeometry is the PDF logo mark's geometry (plan 3c §10.2, G57).
var MarkGeometry = markGeometry
