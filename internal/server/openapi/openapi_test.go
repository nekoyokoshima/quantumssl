package openapi_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/server/openapi"
)

func TestSpec(t *testing.T) {
	t.Parallel()
	require.True(t, json.Valid(openapi.JSON()))
	s, err := openapi.Parse()
	require.NoError(t, err)
	require.NoError(t, s.Resolve(), "every $ref resolves")
	assert.NotEmpty(t, openapi.Refs(openapi.JSON()))
	for path, methods := range s.Paths {
		for method, op := range methods {
			name := method + " " + path
			assert.NotEmpty(t, op.OperationID, name)
			assert.NotEmpty(t, op.Summary, name)
			assert.Contains(t, []string{"read", "scan", "admin", "report"}, op.Scope, name)
			assert.NotEmpty(t, op.Tags, name)
			errs := 0
			for code := range op.Responses {
				if code >= "400" {
					errs++
				}
			}
			assert.GreaterOrEqual(t, errs, 2, "%s lists its error responses", name)
			assert.Contains(t, op.Responses, "401", "%s: every operation takes a token", name)
		}
	}
	p, err := s.View()
	require.NoError(t, err)
	assert.Equal(t, "QuantumSSL API", p.Title)
	var ops int
	for _, g := range p.Groups {
		ops += len(g.Ops)
	}
	assert.Equal(t, 9, ops)
}

// A self-referencing and a very deep schema stop at a cycle and at MaxDepth; an unresolved
// reference is an error.
func TestView_DepthAndCycles(t *testing.T) {
	t.Parallel()
	deep := `{"type":"object","properties":{"a":{"type":"object","properties":{"b":{"type":"object","properties":{"c":{"type":"object","properties":{"d":{"type":"object","properties":{"e":{"type":"object","properties":{"f":{"type":"object","properties":{"g":{"type":"string"}}}}}}}}}}}}}}}`
	doc := `{"openapi":"3.1.0","info":{"title":"T","version":"1"},"tags":[{"name":"X"}],
	  "paths":{"/x":{"get":{"operationId":"x","tags":["X"],"summary":"s","x-scope":"read","security":[{}],
	    "parameters":[{"name":"q","in":"query","schema":{"type":"integer","minimum":1,"maximum":5,"default":2,"enum":[1,2]}}],
	    "requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Node"},"example":{"next":null}}}},
	    "responses":{"200":{"description":"ok","headers":{"Retry-After":{"description":"s"}},"content":{"application/json":{"schema":` + deep + `}}},
	                 "400":{"$ref":"#/components/responses/Bad"}}}}},
	  "components":{"responses":{"Bad":{"description":"bad"}},
	    "schemas":{"Node":{"type":"object","properties":{"next":{"$ref":"#/components/schemas/Node"},"name":{"type":"string","maxLength":9,"pattern":"^a$","format":"x"}}}}}}`
	s, err := openapi.ParseBytes([]byte(doc))
	require.NoError(t, err)
	require.NoError(t, s.Resolve())
	p, err := s.View()
	require.NoError(t, err)
	op := p.Groups[0].Ops[0]
	assert.True(t, op.Anonymous)
	assert.Equal(t, []string{`one of "1", "2"`, "default 2", "from 1 to 5"}, op.Params[0].Schema.Notes)
	body := op.Body[0].Schema
	require.Len(t, body.Children, 2)
	next := body.Children[1] // properties in name order: name, next
	assert.Equal(t, "next", next.Name)
	assert.True(t, next.Cut, "the cycle stops at the second Node")
	assert.Contains(t, op.Body[0].Example, `"next": null`)
	depth, n := 0, op.Responses[0].Bodies[0].Schema
	for len(n.Children) > 0 {
		n, depth = n.Children[0], depth+1
	}
	assert.True(t, n.Cut)
	assert.Less(t, depth, openapi.MaxDepth)
	assert.Equal(t, []string{"Retry-After: s"}, op.Responses[0].Headers)
	assert.Equal(t, "bad", op.Responses[1].Description)

	for _, bad := range []string{
		strings.Replace(doc, `#/components/responses/Bad`, `#/components/responses/Nope`, 1),
		strings.Replace(doc, `#/components/schemas/Node"},"example"`, `#/components/schemas/Gone"},"example"`, 1),
	} {
		s, err := openapi.ParseBytes([]byte(bad))
		require.NoError(t, err)
		assert.Error(t, s.Resolve())
	}
	_, err = openapi.ParseBytes([]byte(`{"openapi":"3.0.0"}`))
	assert.Error(t, err)
	_, err = openapi.ParseBytes([]byte(`{`))
	assert.Error(t, err)
}
