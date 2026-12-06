package store

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Review 4, R4-M1: the leaf certificate's DNS names against an opt-out suffix, wildcards included.
func TestMatchSAN(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		san, suffix string
		want        bool
	}{
		{"example.com", "example.com", true},
		{"www.example.com", "example.com", true},
		{"WWW.Example.COM.", "example.com", true},
		{"*.example.com", "example.com", true},
		{"*.shop.example.com", "example.com", true},
		{"*.com", "example.com", true}, // covers example.com itself
		{"*.com", "www.example.com", false},
		{"notexample.com", "example.com", false},
		{"*.notexample.com", "example.com", false},
		{"example.com.evil", "example.com", false},
		{"*", "example.com", false},
		{"", "example.com", false},
	} {
		assert.Equal(t, tc.want, MatchSAN(tc.san, tc.suffix), "%s under %s", tc.san, tc.suffix)
	}
}
