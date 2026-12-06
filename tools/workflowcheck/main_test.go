package main

import (
	"os"
	"path/filepath"
	"regexp"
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
		{"another owner", "actions/checkout" + hash, "evil/checkout" + hash, "not an action we use"},
		{"docker action", "actions/checkout" + hash, "docker://alpine:3", "not an action we use"},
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
		{"secrets inherit", "make check", "make check\n    secrets: inherit", "field secrets not found"},
		{"expression in run", "make check", "echo ${{ github.ref_name }}", "pass the value through env"},
		{"credentials kept", "persist-credentials: false", "fetch-depth: 1", "persist-credentials"},
		{"cache", "- run: make check", "- uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0", "no cache"},
		{"setup-go cache", "- run: make check", "- uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7.1.0", "cache: false"},
		{"foreign reusable workflow", "    runs-on: ubuntu-24.04\n", "    uses: evil/x/.github/workflows/a.yml@main\n", "own workflows"},
		{"permissions through an anchor", "    permissions: {contents: read}\n", "    outputs: &p {contents: read}\n    permissions: *p\n", ""},
		{"not yaml", "name: x", "name: [", "not an allowed workflow"},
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

// Review 7, R7-L2: ways to break the rules that an earlier version accepted.
func TestReview7_Bypasses(t *testing.T) {
	t.Parallel()
	const runsOn = "    runs-on: ubuntu-24.04\n"
	const write = "    permissions: {contents: write}\n"
	for _, c := range []struct{ name, file, old, new, want string }{
		{"secrets in capitals", "x.yml", "make check", "make check\n        env: {T: \"${{ SECRETS.T }}\"}", "no secrets"},
		{"trigger through an anchor", "x.yml", "name: x\non: {push: {branches: [\"**\"]}}", "name: &t pull_request_target\non: *t", "trigger"},
		{"trigger through an anchor in a list", "x.yml", "name: x\non: {push: {branches: [\"**\"]}}", "name: &t pull_request_target\non: [push, *t]", "trigger"},
		{"trigger through a merge key", "x.yml", "on: {push: {branches: [\"**\"]}}", "env: &t {pull_request_target: x}\non: {<<: *t}", "trigger"},
		{"no trigger", "x.yml", "on: {push: {branches: [\"**\"]}}\n", "", "no trigger"},
		{"job container", "x.yml", runsOn, runsOn + "    container: evil/image:latest\n", "field container not found"},
		{"service container", "x.yml", runsOn, runsOn + "    services: {db: {image: \"evil/image:latest\"}}\n", "field services not found"},
		{"github-script", "x.yml", "- run: make check", "- uses: actions/github-script@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with: {script: \"console.log('${{ github.ref_name }}')\"}", "not an action we use"},
		{"expression in shell", "x.yml", "- run: make check", "- run: make check\n        shell: \"bash -c '${{ github.ref_name }}' {0}\"", "field shell not found"},
		{"write permissions on every branch push", "ci.yml", "{contents: read}", "{contents: write, packages: write, id-token: write}", "may not have packages: write"},
		{"all permissions", "x.yml", "{contents: read}", "write-all", "list its permissions"},
		{"unknown permission level", "x.yml", "{contents: read}", "{contents: admin}", `permission contents: "admin"`},
		{"publish through gh api", "x.yml", "    permissions: {contents: read}\n", write, "may not have contents: write"},
		{"a new job in release.yml", "release.yml", "    permissions: {contents: read}\n", write, "may not have contents: write"},
		{"cache through another setup action", "release.yml", "- run: make check", "- uses: actions/setup-node@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n        with: {cache: npm}", "not an action we use"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if !strings.Contains(good, c.old) {
				t.Fatalf("test case: %q is not in the workflow", c.old)
			}
			got := strings.Join(check(c.file, []byte(strings.Replace(good, c.old, c.new, 1))), "\n")
			if !strings.Contains(got, c.want) {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// Review 7, R7-M1 (owner's decision: two approvals): the real release workflow passes, and no longer
// passes when an approval, or the order behind it, is taken away.
func TestReleaseApprovals(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	if got := check("release.yml", b); len(got) != 0 {
		t.Fatalf("release.yml: %v", got)
	}
	if n := strings.Count(src, "    environment: release\n"); n != 2 {
		t.Fatalf("%d approvals, want 2", n)
	}
	cut := strings.Index(src, "  publish:\n")
	for _, c := range []struct{ name, src, want string }{
		{"no approval before signing", strings.Replace(src, "    environment: release\n", "", 1), "job draft: needs environment: release"},
		{"no approval before publishing", src[:cut] + strings.Replace(src[cut:], "    environment: release\n", "", 1), "job publish: needs environment: release"},
		{"another environment", strings.Replace(src, "environment: release\n", "environment: staging\n", 1), "job draft: needs environment: release"},
		{"image before the approval", strings.Replace(src, "    needs: draft\n", "    needs: tag\n", 1), "job image: must need the job draft"},
		{"publish without its summary", strings.Replace(src, "needs: [image, before-publishing]", "needs: [image]", 1), "job publish: must need the job before-publishing"},
		{"publish although a test failed", src[:cut] + strings.Replace(src[cut:], "    environment: release\n", "    environment: release\n    if: always()\n", 1), "job publish: a job that writes has no if:"},
	} {
		if c.src == src {
			t.Fatalf("%s: the test changed nothing", c.name)
		}
		if got := strings.Join(check("release.yml", []byte(c.src)), "\n"); !strings.Contains(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	// Every test job is required before the first approval, Windows included.
	if !strings.Contains(src, "    needs: [checks, full-suite, macos, windows]\n") || strings.Contains(src, "continue-on-error") {
		t.Error("a test job is not required before approval 1")
	}
	if !strings.Contains(src, "    needs: [draft, image, smoke-amd64, smoke-arm64, windows-amd64, windows-arm64]\n") {
		t.Error("a test of the released files is not required before approval 2")
	}
	// The summaries run nothing of the tagged commit: no checkout, no script.
	for _, id := range []string{"before-signing", "before-publishing"} {
		i := strings.Index(src, "  "+id+":\n")
		body := src[i+3:]
		body = body[:regexp.MustCompile(`\n\n  [a-z]`).FindStringIndex(body)[0]]
		for _, bad := range []string{"actions/checkout", "tools/"} {
			if i < 0 || strings.Contains(body, bad) {
				t.Errorf("%s: contains %s", id, bad)
			}
		}
		for _, want := range []string{`repos/$REPO/commits/refs/heads/main`, `repos/$REPO/compare/$main...$commit`, "GITHUB_STEP_SUMMARY", `[ "$on_main" = yes ]`} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: does not contain %s", id, want)
			}
		}
	}
}
