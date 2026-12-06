package report

import (
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// Brand colours: the colour tokens of brand/tokens.json (plan 3c §10). The HTML report's
// stylesheet and the PDF take their colours from here; TestBrandColours holds this table equal to
// tokens.json, as the portal's TestCSS_Tokens does for app.css.
var brandColours = map[string]string{
	"paper":       "#F5F6F8",
	"surface":     "#FFFFFF",
	"ink":         "#0B1220",
	"ink-muted":   "#4B5563",
	"line":        "#D6DAE1",
	"petrol":      "#00616B",
	"petrol-tint": "#D3ECEA",
	"grade-a":     "#127A3A",
	"grade-b":     "#4D7C0F",
	"grade-c":     "#B45309",
	"grade-f":     "#B91C1C",
	"grade-t":     "#5B6170",
}

// BrandColour is a colour token's value ("#00616B" for "petrol"). It panics on an unknown token:
// token names are constants in this package, never data.
func BrandColour(token string) string {
	v, ok := brandColours[token]
	if !ok {
		panic("report: unknown colour token " + token)
	}
	return v
}

// GradeToken is the colour token of a grade (docs/brand/README.md, colour table): A+ and A are
// grade-a; A- and B grade-b; C and D grade-c; E and F grade-f; T, M and no grade grade-t. The
// portal's app.css maps the grade classes the same way (TestCSS_GradeMapping).
func GradeToken(grade string) string {
	switch grade {
	case "A+", "A":
		return "grade-a"
	case "A-", "B":
		return "grade-b"
	case "C", "D":
		return "grade-c"
	case "E", "F":
		return "grade-f"
	}
	return "grade-t"
}

// StatusToken is the colour token of a status (the same table): PASS grade-a, PQC_NON_PROFILE
// grade-b, INTERIM grade-c, WEAK grade-f, UNKNOWN and NOT_APPLICABLE grade-t.
func StatusToken(s rules.Status) string {
	switch s {
	case rules.Pass:
		return "grade-a"
	case rules.PQCNonProfile:
		return "grade-b"
	case rules.Interim:
		return "grade-c"
	case rules.Weak:
		return "grade-f"
	}
	return "grade-t"
}
