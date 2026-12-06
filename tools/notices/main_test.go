package main

import (
	"strings"
	"testing"
)

func TestVerify(t *testing.T) {
	t.Parallel()
	base := func() config {
		return config{Approved: []string{"MIT"}, Modules: map[string][]string{"example.com/a": {"MIT"}},
			Vendored: []vendored{{Name: "v", Licenses: []string{"MIT"}, Files: []string{"f"}}}}
	}
	mods := []module{{path: "example.com/a"}}
	for _, c := range []struct {
		name string
		edit func(*config)
		want string
	}{
		{"good", func(*config) {}, ""},
		{"new dependency", func(c *config) { delete(c.Modules, "example.com/a") }, "no licence given"},
		{"licence not approved", func(c *config) { c.Modules["example.com/a"] = []string{"GPL-3.0-only"} }, "not approved"},
		{"stale entry", func(c *config) { c.Modules["example.com/gone"] = []string{"MIT"} }, "not compiled"},
		{"vendored without a file", func(c *config) { c.Vendored[0].Files = nil }, "no licence file"},
		{"vendored licence not approved", func(c *config) { c.Vendored[0].Licenses = []string{"X"} }, "not approved"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			cfg := base()
			c.edit(&cfg)
			err := verify(cfg, mods)
			if (c.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}
