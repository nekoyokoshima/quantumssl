// Package openapi holds the hand-written OpenAPI 3.1 description of the /api/v1 operations
// (docs/plans/phase-3b.md §11) and the small model the server-rendered docs page uses (G42).
package openapi

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

//go:embed openapi.json
var raw []byte

// JSON is the embedded spec as served at /admin/api/openapi.json.
func JSON() []byte { return raw }

// MaxDepth is how deep the docs page nests schemas.
const MaxDepth = 6

// Spec is the part of an OpenAPI document the docs page uses.
type Spec struct {
	OpenAPI    string                           `json:"openapi"`
	Info       Info                             `json:"info"`
	Tags       []Tag                            `json:"tags"`
	Paths      map[string]map[string]*Operation `json:"paths"`
	Components Components                       `json:"components"`

	src []byte
}

// Info is the document's title, version and description.
type Info struct {
	Title, Version, Description string
}

// Tag groups operations.
type Tag struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// Components are the shared parameters, responses and schemas.
type Components struct {
	Parameters map[string]*Parameter `json:"parameters"`
	Responses  map[string]*Response  `json:"responses"`
	Schemas    map[string]*Schema    `json:"schemas"`
}

// Operation is one method on one path.
type Operation struct {
	OperationID string                `json:"operationId"`
	Tags        []string              `json:"tags"`
	Summary     string                `json:"summary"`
	Description string                `json:"description"`
	Scope       string                `json:"x-scope"`
	Security    []map[string][]string `json:"security"`
	Parameters  []*Parameter          `json:"parameters"`
	RequestBody *RequestBody          `json:"requestBody"`
	Responses   map[string]*Response  `json:"responses"`
}

// Parameter is a path or query parameter, or a reference to one.
type Parameter struct {
	Ref         string  `json:"$ref"`
	Name        string  `json:"name"`
	In          string  `json:"in"`
	Required    bool    `json:"required"`
	Description string  `json:"description"`
	Schema      *Schema `json:"schema"`
}

// RequestBody is an operation's body.
type RequestBody struct {
	Required bool                  `json:"required"`
	Content  map[string]*MediaType `json:"content"`
}

// MediaType is a body or response in one content type.
type MediaType struct {
	Schema  *Schema         `json:"schema"`
	Example json.RawMessage `json:"example"`
}

// Response is one status code's answer, or a reference to one.
type Response struct {
	Ref         string                `json:"$ref"`
	Description string                `json:"description"`
	Content     map[string]*MediaType `json:"content"`
	Headers     map[string]*Header    `json:"headers"`
}

// Header is a response header.
type Header struct {
	Description string `json:"description"`
}

// Schema is the subset of JSON Schema the spec uses.
type Schema struct {
	Ref                  string             `json:"$ref"`
	Type                 string             `json:"type"`
	Format               string             `json:"format"`
	Description          string             `json:"description"`
	Pattern              string             `json:"pattern"`
	Enum                 []any              `json:"enum"`
	Default              any                `json:"default"`
	Minimum              *float64           `json:"minimum"`
	Maximum              *float64           `json:"maximum"`
	MaxLength            *int               `json:"maxLength"`
	Required             []string           `json:"required"`
	Properties           map[string]*Schema `json:"properties"`
	Items                *Schema            `json:"items"`
	AdditionalProperties any                `json:"additionalProperties"`
}

// Parse reads the embedded spec.
func Parse() (*Spec, error) { return ParseBytes(raw) }

// ParseBytes reads a spec.
func ParseBytes(b []byte) (*Spec, error) {
	var s Spec
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(s.OpenAPI, "3.1") {
		return nil, fmt.Errorf("openapi: version %q, want 3.1", s.OpenAPI)
	}
	s.src = b
	return &s, nil
}

const (
	refSchema    = "#/components/schemas/"
	refResponse  = "#/components/responses/"
	refParameter = "#/components/parameters/"
)

// Errors for references that do not resolve.
var errRef = errors.New("openapi: unresolved $ref")

// SchemaRef resolves a schema reference.
func (s *Spec) SchemaRef(ref string) (string, *Schema, error) {
	name, ok := strings.CutPrefix(ref, refSchema)
	if sc := s.Components.Schemas[name]; ok && sc != nil {
		return name, sc, nil
	}
	return "", nil, fmt.Errorf("%w: %s", errRef, ref)
}

// Response resolves a response, following its reference.
func (s *Spec) Response(r *Response) (*Response, error) {
	if r == nil || r.Ref == "" {
		return r, nil
	}
	name, ok := strings.CutPrefix(r.Ref, refResponse)
	if rr := s.Components.Responses[name]; ok && rr != nil {
		return rr, nil
	}
	return nil, fmt.Errorf("%w: %s", errRef, r.Ref)
}

// Parameter resolves a parameter, following its reference.
func (s *Spec) Parameter(p *Parameter) (*Parameter, error) {
	if p == nil || p.Ref == "" {
		return p, nil
	}
	name, ok := strings.CutPrefix(p.Ref, refParameter)
	if pp := s.Components.Parameters[name]; ok && pp != nil {
		return pp, nil
	}
	return nil, fmt.Errorf("%w: %s", errRef, p.Ref)
}

// Refs returns every $ref in the spec (for the resolution test).
func Refs(b []byte) []string {
	var v any
	if json.Unmarshal(b, &v) != nil {
		return nil
	}
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				if s, ok := e.(string); ok && k == "$ref" {
					out = append(out, s)
				}
				walk(e)
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(v)
	return out
}

// Resolve checks that every reference in the spec resolves.
func (s *Spec) Resolve() error {
	for _, ref := range Refs(s.src) {
		var err error
		switch {
		case strings.HasPrefix(ref, refSchema):
			_, _, err = s.SchemaRef(ref)
		case strings.HasPrefix(ref, refResponse):
			_, err = s.Response(&Response{Ref: ref})
		case strings.HasPrefix(ref, refParameter):
			_, err = s.Parameter(&Parameter{Ref: ref})
		default:
			err = fmt.Errorf("%w: %s", errRef, ref)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// The docs page view.

// Page is the docs page: the operations grouped by tag.
type Page struct {
	Title, Version, Description string
	Groups                      []Group
}

// Group is one tag's operations.
type Group struct {
	Name, Description string
	Ops               []Op
}

// Op is one operation as shown.
type Op struct {
	ID, Method, Path, Summary, Description, Scope string
	Anonymous                                     bool // the operation also works without a token
	Params                                        []Param
	Body                                          []Body
	Responses                                     []Resp
}

// Param is one parameter as shown.
type Param struct {
	Name, In, Description string
	Required              bool
	Schema                Node
}

// Body is a request body in one content type.
type Body struct {
	Type    string
	Schema  Node
	Example string
}

// Resp is one response as shown.
type Resp struct {
	Status, Description string
	Headers             []string
	Bodies              []Body
}

// Node is a schema as a nested list: a name, a type line, constraints, and children.
type Node struct {
	Name, Type, Description string
	Required                bool
	Notes                   []string // enum, default, range, pattern
	Children                []Node
	Cut                     bool // the depth limit or a cycle stopped here
}

var methodOrder = []string{"get", "post", "put", "patch", "delete"}

// View builds the docs page.
func (s *Spec) View() (*Page, error) {
	p := &Page{Title: s.Info.Title, Version: s.Info.Version, Description: s.Info.Description}
	byTag := map[string][]Op{}
	for path, methods := range s.Paths {
		for method, op := range methods {
			o, err := s.op(path, method, op)
			if err != nil {
				return nil, err
			}
			tag := "Other"
			if len(op.Tags) > 0 {
				tag = op.Tags[0]
			}
			byTag[tag] = append(byTag[tag], o)
		}
	}
	for _, t := range s.Tags {
		ops := byTag[t.Name]
		sort.Slice(ops, func(i, j int) bool {
			if ops[i].Path != ops[j].Path {
				return ops[i].Path < ops[j].Path
			}
			return slices.Index(methodOrder, strings.ToLower(ops[i].Method)) < slices.Index(methodOrder, strings.ToLower(ops[j].Method))
		})
		if len(ops) > 0 {
			p.Groups = append(p.Groups, Group{Name: t.Name, Description: t.Description, Ops: ops})
		}
	}
	return p, nil
}

func (s *Spec) op(path, method string, op *Operation) (Op, error) {
	o := Op{ID: op.OperationID, Method: strings.ToUpper(method), Path: path, Summary: op.Summary, Description: op.Description, Scope: op.Scope}
	for _, sec := range op.Security {
		if len(sec) == 0 {
			o.Anonymous = true
		}
	}
	for _, pr := range op.Parameters {
		p, err := s.Parameter(pr)
		if err != nil {
			return o, err
		}
		o.Params = append(o.Params, Param{Name: p.Name, In: p.In, Description: p.Description, Required: p.Required, Schema: s.node("", p.Schema, false, 0, nil)})
	}
	if rb := op.RequestBody; rb != nil {
		o.Body = s.bodies(rb.Content)
	}
	codes := make([]string, 0, len(op.Responses))
	for c := range op.Responses {
		codes = append(codes, c)
	}
	sort.Strings(codes)
	for _, c := range codes {
		r, err := s.Response(op.Responses[c])
		if err != nil {
			return o, err
		}
		resp := Resp{Status: c, Description: r.Description, Bodies: s.bodies(r.Content)}
		for h, hd := range r.Headers {
			resp.Headers = append(resp.Headers, h+": "+hd.Description)
		}
		sort.Strings(resp.Headers)
		o.Responses = append(o.Responses, resp)
	}
	return o, nil
}

func (s *Spec) bodies(content map[string]*MediaType) []Body {
	types := make([]string, 0, len(content))
	for t := range content {
		types = append(types, t)
	}
	sort.Strings(types)
	var out []Body
	for _, t := range types {
		mt := content[t]
		b := Body{Type: t, Schema: s.node("", mt.Schema, false, 0, nil)}
		if len(mt.Example) > 0 {
			var v any
			if json.Unmarshal(mt.Example, &v) == nil {
				if pretty, err := json.MarshalIndent(v, "", "  "); err == nil {
					b.Example = string(pretty)
				}
			}
		}
		out = append(out, b)
	}
	return out
}

// node turns a schema into a nested list, resolving references, at most MaxDepth levels deep and
// stopping at a reference already on the current path (a cycle).
func (s *Spec) node(name string, sc *Schema, required bool, depth int, seen []string) Node {
	n := Node{Name: name, Required: required}
	if sc == nil {
		n.Type = "any"
		return n
	}
	if sc.Ref != "" {
		ref, target, err := s.SchemaRef(sc.Ref)
		if err != nil {
			n.Type = "unresolved reference"
			return n
		}
		n.Type = ref
		if slices.Contains(seen, ref) || depth >= MaxDepth {
			n.Cut = true
			return n
		}
		inner := s.node(name, target, required, depth, append(seen, ref))
		inner.Type = ref + " (" + inner.Type + ")"
		return inner
	}
	n.Type, n.Description = sc.Type, sc.Description
	if n.Type == "" {
		n.Type = "any"
	}
	if sc.Format != "" {
		n.Type += ", " + sc.Format
	}
	if len(sc.Enum) > 0 {
		var vals []string
		for _, e := range sc.Enum {
			vals = append(vals, fmt.Sprintf("%q", fmt.Sprint(e)))
		}
		n.Notes = append(n.Notes, "one of "+strings.Join(vals, ", "))
	}
	if sc.Default != nil {
		n.Notes = append(n.Notes, fmt.Sprintf("default %v", sc.Default))
	}
	if sc.Minimum != nil || sc.Maximum != nil {
		lo, hi := "", ""
		if sc.Minimum != nil {
			lo = fmt.Sprint(*sc.Minimum)
		}
		if sc.Maximum != nil {
			hi = fmt.Sprint(*sc.Maximum)
		}
		n.Notes = append(n.Notes, "from "+orAny(lo)+" to "+orAny(hi))
	}
	if sc.MaxLength != nil {
		n.Notes = append(n.Notes, fmt.Sprintf("at most %d characters", *sc.MaxLength))
	}
	if sc.Pattern != "" {
		n.Notes = append(n.Notes, "pattern "+sc.Pattern)
	}
	if depth+1 >= MaxDepth && (len(sc.Properties) > 0 || sc.Items != nil) {
		n.Cut = true
		return n
	}
	if sc.Items != nil {
		n.Children = append(n.Children, s.node("items", sc.Items, false, depth+1, seen))
	}
	props := make([]string, 0, len(sc.Properties))
	for k := range sc.Properties {
		props = append(props, k)
	}
	sort.Strings(props)
	for _, k := range props {
		n.Children = append(n.Children, s.node(k, sc.Properties[k], slices.Contains(sc.Required, k), depth+1, seen))
	}
	return n
}

func orAny(s string) string {
	if s == "" {
		return "any"
	}
	return s
}
