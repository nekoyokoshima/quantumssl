// Command workflowcheck enforces the hardening rules for the GitHub Actions workflows
// (docs/plans/phase-4.md §5.2). actionlint checks the syntax; this checks our policy.
//
//	go run -C tools ./workflowcheck "$PWD/.github/workflows"
package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

var (
	// Only GitHub's own actions, by full commit hash.
	actionRE = regexp.MustCompile(`^actions/[a-z0-9-]+@[0-9a-f]{40}$`)
	localRE  = regexp.MustCompile(`^\./\.github/workflows/[a-z0-9-]+\.yml$`)
	// The version as a comment next to the hash.
	usesLineRE  = regexp.MustCompile(`^\s*(- )?uses:\s+actions/`)
	versionRE   = regexp.MustCompile(`@[0-9a-f]{40} # v\d+\.\d+\.\d+$`)
	runnerRE    = regexp.MustCompile(`^(ubuntu|macos|windows)-[0-9][0-9a-z.-]*$`)
	secretsRE   = regexp.MustCompile(`\bsecrets\b`)
	badTriggers = []string{"pull_request_target", "workflow_run", "schedule"}
	// cacheFiles may use actions/cache: nothing they build is released.
	cacheFiles = []string{"ci.yml"}
)

type workflow struct {
	On          yaml.Node      `yaml:"on"`
	Permissions yaml.Node      `yaml:"permissions"`
	Jobs        map[string]job `yaml:"jobs"`
}

type job struct {
	RunsOn      yaml.Node `yaml:"runs-on"`
	Uses        string    `yaml:"uses"`
	Timeout     int       `yaml:"timeout-minutes"`
	Environment yaml.Node `yaml:"environment"`
	Permissions yaml.Node `yaml:"permissions"`
	Steps       []step    `yaml:"steps"`
}

type step struct {
	Uses string            `yaml:"uses"`
	Run  string            `yaml:"run"`
	With map[string]string `yaml:"with"`
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: workflowcheck .github/workflows")
		os.Exit(2)
	}
	entries, err := os.ReadDir(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	n, failed := 0, false
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(os.Args[1], e.Name())) // #nosec G304 G703 -- the folder is this tool's own argument
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		n++
		for _, p := range check(e.Name(), b) {
			fmt.Fprintf(os.Stderr, "%s: %s\n", e.Name(), p)
			failed = true
		}
	}
	if n == 0 {
		fmt.Fprintln(os.Stderr, "no workflows found")
		failed = true
	}
	if failed {
		os.Exit(1)
	}
}

// check returns what breaks the rules in one workflow file.
func check(name string, b []byte) []string {
	var out []string
	add := func(format string, a ...any) { out = append(out, fmt.Sprintf(format, a...)) }
	if filepath.Ext(name) != ".yml" {
		add("workflow files end in .yml")
	}
	var w workflow
	d := yaml.NewDecoder(bytes.NewReader(b))
	if err := d.Decode(&w); err != nil {
		return append(out, "not a workflow: "+err.Error())
	}
	if err := d.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		add("more than one YAML document")
	}
	for _, t := range triggers(&w.On) {
		if slices.Contains(badTriggers, t) {
			add("trigger %s is not allowed", t)
		}
	}
	if w.Permissions.Kind != yaml.MappingNode || len(w.Permissions.Content) != 0 {
		add("the top level must say permissions: {}")
	}
	if secretsRE.Match(stripComments(b)) {
		add("no secrets: a job uses its own github.token")
	}
	for i, line := range strings.Split(string(b), "\n") {
		if usesLineRE.MatchString(line) && !versionRE.MatchString(line) {
			add("line %d: an action needs its full commit hash and the version as a comment (# v1.2.3)", i+1)
		}
	}
	if len(w.Jobs) == 0 {
		add("no jobs")
	}
	for id, j := range w.Jobs {
		if resolve(&j.Permissions).Kind != yaml.MappingNode {
			add("job %s: list its permissions", id)
		}
		if j.Uses != "" {
			if !localRE.MatchString(j.Uses) {
				add("job %s: only this repository's own workflows may be called, not %s", id, j.Uses)
			}
			continue
		}
		if j.Timeout <= 0 {
			add("job %s: no timeout-minutes", id)
		}
		if j.RunsOn.Kind != yaml.ScalarNode || !fixedRunner(j.RunsOn.Value) {
			add("job %s: runs-on must be one GitHub-hosted label with a fixed version", id)
		}
		for i, s := range j.Steps {
			if strings.Contains(s.Run, "${{") {
				add("job %s step %d: no ${{ }} inside run; pass the value through env", id, i+1)
			}
			if strings.Contains(s.Run, "publish.sh") || strings.Contains(s.Run, "--draft=false") {
				if env := resolve(&j.Environment); env.Kind != yaml.ScalarNode || env.Value != "release" {
					add("job %s step %d: publishing needs environment: release (the approval)", id, i+1)
				}
			}
			if s.Uses == "" {
				continue
			}
			if !actionRE.MatchString(s.Uses) {
				add("job %s step %d: %s is not a GitHub action pinned by commit hash", id, i+1, s.Uses)
			}
			action, _, _ := strings.Cut(s.Uses, "@")
			switch {
			case action == "actions/checkout" && s.With["persist-credentials"] != "false":
				add("job %s step %d: checkout needs persist-credentials: false", id, i+1)
			case action == "actions/setup-go" && s.With["cache"] != "false":
				add("job %s step %d: setup-go needs cache: false", id, i+1)
			case action == "actions/cache" && !slices.Contains(cacheFiles, name):
				add("job %s step %d: no cache in this workflow", id, i+1)
			}
		}
	}
	slices.Sort(out)
	return out
}

// resolve follows a YAML alias (*name) to its anchor.
func resolve(n *yaml.Node) *yaml.Node {
	if n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

func fixedRunner(label string) bool {
	return runnerRE.MatchString(label) && !strings.Contains(label, "latest")
}

// triggers are the event names under on:, in any of its three forms.
func triggers(on *yaml.Node) []string {
	var out []string
	switch on.Kind {
	case yaml.ScalarNode:
		out = append(out, on.Value)
	case yaml.SequenceNode:
		for _, n := range on.Content {
			out = append(out, n.Value)
		}
	case yaml.MappingNode:
		for i := 0; i < len(on.Content); i += 2 {
			out = append(out, on.Content[i].Value)
		}
	}
	return out
}

// stripComments removes whole-line comments, so a comment may mention secrets.
func stripComments(b []byte) []byte {
	var out []byte
	for line := range bytes.Lines(b) {
		if !bytes.HasPrefix(bytes.TrimSpace(line), []byte("#")) {
			out = append(out, line...)
		}
	}
	return out
}
