package report

import (
	"encoding/hex"
	"math"

	"github.com/signintech/gopdf"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// The brand in the PDF report (plan 3c §10.2, G57): colours from the token table, the grade
// badge in its grade's colour, status words in their status's colour, and the logo drawn with
// gopdf shapes from the geometry of brand/logos/quantumssl-mark.svg (TestPDFMarkGeometry
// reads these numbers back from the master). Outside the portal header the logo is one colour
// (docs/brand/README.md): ink.

// brandRGB is a colour token as 8-bit red, green and blue.
func brandRGB(token string) (r, g, b uint8) {
	c, err := hex.DecodeString(BrandColour(token)[1:])
	if err != nil || len(c) != 3 {
		panic("report: bad colour token " + token)
	}
	return c[0], c[1], c[2]
}

func (p *pdfWriter) textColour(token string)   { p.g.SetTextColor(brandRGB(token)) }
func (p *pdfWriter) fillColour(token string)   { p.g.SetFillColor(brandRGB(token)) }
func (p *pdfWriter) strokeColour(token string) { p.g.SetStrokeColor(brandRGB(token)) }

// markGeometry is the mark in its 64-unit box: the shackle (a stroke of width 6 with round caps:
// down the two sides from y 30 to y 20 and a half circle of radius 12 over the top, centred on
// x 32), the body (a rounded rectangle) and the eight lattice holes.
var markGeometry = struct {
	ShackleLeft, ShackleRight, ShackleTop, ShackleBottom, ShackleRadius, ShackleWidth float64
	BodyX0, BodyY0, BodyX1, BodyY1, BodyRadius                                        float64
	HoleRadius                                                                        float64
	Holes                                                                             [][2]float64
}{
	ShackleLeft: 20, ShackleRight: 44, ShackleTop: 20, ShackleBottom: 30, ShackleRadius: 12, ShackleWidth: 6,
	BodyX0: 8, BodyY0: 30, BodyX1: 56, BodyY1: 62, BodyRadius: 6,
	HoleRadius: 2.6,
	Holes:      [][2]float64{{22, 38}, {32, 38}, {42, 38}, {27, 46}, {37, 46}, {22, 54}, {32, 54}, {42, 54}},
}

// circle fills a circle as a polygon of 24 points.
func (p *pdfWriter) circle(cx, cy, r float64) {
	pts := make([]gopdf.Point, 0, 24)
	for i := 0; i < 24; i++ {
		a := 2 * math.Pi * float64(i) / 24
		pts = append(pts, gopdf.Point{X: cx + r*math.Cos(a), Y: cy + r*math.Sin(a)})
	}
	p.g.Polygon(pts, "F")
}

// mark draws the logo mark at (x, y), size points square, in one colour.
func (p *pdfWriter) mark(x, y, size float64, token string) {
	m := markGeometry
	s := size / 64
	px := func(v float64) float64 { return x + v*s }
	py := func(v float64) float64 { return y + v*s }
	p.fillColour(token)
	p.strokeColour(token)
	// The shackle: both sides, the half circle as short segments, round caps at the ends.
	p.g.SetLineWidth(m.ShackleWidth * s)
	p.g.Line(px(m.ShackleLeft), py(m.ShackleBottom), px(m.ShackleLeft), py(m.ShackleTop))
	p.g.Line(px(m.ShackleRight), py(m.ShackleBottom), px(m.ShackleRight), py(m.ShackleTop))
	cx := (m.ShackleLeft + m.ShackleRight) / 2
	const steps = 16
	for i := 0; i < steps; i++ {
		a0, a1 := math.Pi+math.Pi*float64(i)/steps, math.Pi+math.Pi*float64(i+1)/steps
		p.g.Line(px(cx+m.ShackleRadius*math.Cos(a0)), py(m.ShackleTop+m.ShackleRadius*math.Sin(a0)),
			px(cx+m.ShackleRadius*math.Cos(a1)), py(m.ShackleTop+m.ShackleRadius*math.Sin(a1)))
		p.circle(px(cx+m.ShackleRadius*math.Cos(a1)), py(m.ShackleTop+m.ShackleRadius*math.Sin(a1)), m.ShackleWidth*s/2)
	}
	p.circle(px(m.ShackleLeft), py(m.ShackleTop), m.ShackleWidth*s/2)
	// The body, then the holes in the page colour.
	_ = p.g.Rectangle(px(m.BodyX0), py(m.BodyY0), px(m.BodyX1), py(m.BodyY1), "F", m.BodyRadius*s, 6)
	p.fillColour("surface")
	for _, h := range m.Holes {
		p.circle(px(h[0]), py(h[1]), m.HoleRadius*s)
	}
}

// logo draws the horizontal lockup in ink: the mark and the name in Plex Sans SemiBold, the font
// the wordmark is outlined from.
func (p *pdfWriter) logo() error {
	const size = 24.0
	p.mark(marginX, p.y, size, "ink")
	p.textColour("ink")
	_ = p.g.SetFont(fontBold, "", 15)
	p.g.SetXY(marginX+size+5, p.y+5)
	if err := p.g.Cell(nil, "QuantumSSL"); err != nil {
		return err
	}
	p.y += size + 12
	return nil
}

// badge draws the grade badge: a rounded square in the grade's colour with "Grade" and the
// letter in white. The letter is text, so it can be selected and extracted.
func (p *pdfWriter) badge(grade string) error {
	const size, radius = 96.0, 9.0
	if p.y+size > p.bottom() {
		p.newPage()
	}
	x, y := marginX, p.y
	p.fillColour(GradeToken(grade))
	if err := p.g.Rectangle(x, y, x+size, y+size, "F", radius, 6); err != nil {
		return err
	}
	p.textColour("surface")
	write := func(font string, pt float64, s string, top float64) error {
		_ = p.g.SetFont(font, "", pt)
		w, err := p.g.MeasureTextWidth(s)
		if err != nil {
			return err
		}
		p.g.SetXY(x+(size-w)/2, top)
		return p.g.Cell(nil, s)
	}
	if err := write(fontBold, 9, "Grade", y+12); err != nil {
		return err
	}
	if err := write(fontBold, 48, grade, y+28); err != nil {
		return err
	}
	p.textColour("ink")
	p.y += size + 10
	return nil
}

// statusWords maps a status word back to its status, for colouring status columns.
var statusWords = func() map[string]rules.Status {
	m := map[string]rules.Status{}
	for _, s := range []rules.Status{rules.Pass, rules.Interim, rules.PQCNonProfile, rules.Weak, rules.Unknown, rules.NotApplicable} {
		m[StatusWord(s)] = s
	}
	return m
}()
