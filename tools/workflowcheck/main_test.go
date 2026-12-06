package main

import (
	"strings"
	"testing"
)

const good = `name: x
on: {push: {branches: ["**"]}}
permissions: {}
jobs:
  a:
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions: {contents: read}
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - run: make check
`

func TestCheck(t *testing.T) {
	t.Parallel()
	const hash = "@3d3c42e5aac5ba805825da76410c181273ba90b1"
	for _, c := range []struct{ name, old, new, want string }{
		{"good", "", "", ""},
		{"action by tag", hash + " # v7.0.1", "@v7", "full commit hash"},
		{"no version comment", " # v7.0.1", "", "version as a comment"},
		{"another owner", "actions/checkout" + hash, "evil/checkout" + hash, "not a GitHub action"},
		{"docker action", "actions/checkout" + hash, "docker://alpine:3", "not a GitHub action"},
		{"pull_request_target", `{push: {branches: ["**"]}}`, "pull_request_target", "not allowed"},
		{"pull_request_target in a list", `{push: {branches: ["**"]}}`, "[push, pull_request_target]", "not allowed"},
		{"schedule", `{push: {branches: ["**"]}}`, `{schedule: [{cron: "0 0 * * *"}]}`, "not allowed"},
		{"no top-level permissions", "permissions: {}\n", "", "permissions: {}"},
		{"write-all", "permissions: {}\n", "permissions: write-all\n", "permissions: {}"},
		{"job without permissions", "    permissions: {contents: read}\n", "", "list its permissions"},
		{"no time limit", "    timeout-minutes: 5\n", "", "no timeout-minutes"},
		{"self-hosted", "ubuntu-24.04", "self-hosted", "fixed version"},
		{"runner list", "ubuntu-24.04", "[self-hosted, macos]", "fixed version"},
		{"latest", "ubuntu-24.04", "ubuntu-latest", "fixed version"},
		{"secret", "make check", "make check\n        env: {T: \"${{ secrets.T }}\"}", "no secrets"},
		{"secrets inherit", "make check", "make check\n    secrets: inherit", "no secrets"},
		{"expression in run", "make check", "echo ${{ github.ref_name }}", "pass the value through env"},
		{"credentials kept", "persist-credentials: false", "fetch-depth: 1", "persist-credentials"},
		{"cache", "- run: make check", "- uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0", "no cache"},
		{"setup-go cache", "- run: make check", "- uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0", "cache: false"},
		{"foreign reusable workflow", "    runs-on: ubuntu-24.04\n", "    uses: evil/x/.github/workflows/a.yml@main\n", "own workflows"},
		{"publish without approval", "make check", "tools/release/publish.sh", "needs environment: release"},
		{"draft published without approval", "make check", "gh release edit v1 --draft=false", "needs environment: release"},
		{"publish in another environment", "- run: make check", "- run: tools/release/publish.sh\n    environment: staging", "needs environment: release"},
		{"publish with approval", "- run: make check", "- run: tools/release/publish.sh\n    environment: release", ""},
		{"permissions through an anchor", "    permissions: {contents: read}\n", "    env: &p {contents: read}\n    permissions: *p\n", ""},
		{"not yaml", "name: x", "name: [", "not a workflow"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			src := good
			if c.old != "" {
				if !strings.Contains(src, c.old) {
					t.Fatalf("test case: %q is not in the workflow", c.old)
				}
				src = strings.Replace(src, c.old, c.new, 1)
			}
			got := strings.Join(check("x.yml", []byte(src)), "\n")
			if c.want == "" && got != "" {
				t.Fatalf("unexpected: %s", got)
			}
			if !strings.Contains(got, c.want) {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
	if got := check("x.yaml", []byte(good)); len(got) != 1 {
		t.Errorf("a .yaml name: %v", got)
	}
}
