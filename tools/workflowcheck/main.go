// Command workflowcheck enforces the hardening rules for the GitHub Actions workflows
// (docs/plans/phase-4.md §5.2, review 7). actionlint checks the syntax; this checks our policy.
// Everything is an allowlist: a trigger, key, action or write permission that is not listed here is
// refused, so a new one needs a change to this file too.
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
	// triggers allowed in any workflow. Not pull_request_target, workflow_run or schedule.
	allowedTriggers = []string{"push", "workflow_dispatch", "workflow_call"}
	// allowedActions: GitHub's own actions that we use, each by full commit hash.
	allowedActions = []string{"actions/checkout", "actions/setup-go", "actions/cache", "actions/upload-artifact",
		"actions/download-artifact", "actions/attest"}
	// cacheFiles may use actions/cache: nothing they build is released.
	cacheFiles = []string{"ci.yml"}
	// writers are the only jobs with a write permission, by file. Every other job only reads.
	writers = map[string]map[string]writer{
		"release.yml": {
			"draft":             {perms: []string{"contents", "id-token", "attestations"}, approval: true},
			"image":             {perms: []string{"packages", "id-token", "attestations"}, after: "draft"},
			"before-publishing": {perms: []string{"contents"}, after: "image"}, // to read the draft
			"publish":           {perms: []string{"contents", "packages"}, approval: true, after: "before-publishing"},
		},
	}

	hashRE  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	localRE = regexp.MustCompile(`^\./\.github/workflows/[a-z0-9-]+\.yml$`)
	// The version as a comment next to the hash.
	usesLineRE = regexp.MustCompile(`^\s*(- )?uses:\s+actions/`)
	versionRE  = regexp.MustCompile(`@[0-9a-f]{40} # v\d+\.\d+\.\d+$`)
	runnerRE   = regexp.MustCompile(`^(ubuntu|macos|windows)-[0-9][0-9a-z.-]*$`)
	secretsRE  = regexp.MustCompile(`(?i)\bsecrets\b`) // expressions ignore case
)

// writer is what a job may write, and what stands before it.
type writer struct {
	perms    []string
	approval bool   // the job itself waits for the maintainer (environment: release)
	after    string // the job needs this writer, which has its approval behind it
}

// The keys a workflow may have. Anything else (container, services, defaults, shell, strategy, …) is
// refused by the strict decoder.
type workflow struct {
	Name        string         `yaml:"name"`
	On          yaml.Node      `yaml:"on"`
	Permissions yaml.Node      `yaml:"permissions"`
	Concurrency yaml.Node      `yaml:"concurrency"`
	Env         yaml.Node      `yaml:"env"`
	Jobs        map[string]job `yaml:"jobs"`
}

type job struct {
	Name            string            `yaml:"name"`
	Needs           yaml.Node         `yaml:"needs"`
	If              string            `yaml:"if"`
	RunsOn          yaml.Node         `yaml:"runs-on"`
	Uses            string            `yaml:"uses"`
	Timeout         int               `yaml:"timeout-minutes"`
	ContinueOnError bool              `yaml:"continue-on-error"`
	Environment     yaml.Node         `yaml:"environment"`
	Permissions     yaml.Node         `yaml:"permissions"`
	Outputs         map[string]string `yaml:"outputs"`
	Steps           []step            `yaml:"steps"`
}

type step struct {
	Name string            `yaml:"name"`
	ID   string            `yaml:"id"`
	If   string            `yaml:"if"`
	Uses string            `yaml:"uses"`
	With map[string]string `yaml:"with"`
	Env  map[string]string `yaml:"env"`
	Run  string            `yaml:"run"`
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
	d.KnownFields(true)
	if err := d.Decode(&w); err != nil {
		return append(out, "not an allowed workflow: "+err.Error())
	}
	if err := d.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		add("more than one YAML document")
	}
	names := list(&w.On)
	if len(names) == 0 {
		add("no trigger")
	}
	for _, t := range names {
		if !slices.Contains(allowedTriggers, t) {
			add("trigger %q is not allowed", t)
		}
	}
	if p := resolve(&w.Permissions); p.Kind != yaml.MappingNode || len(p.Content) != 0 {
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
		for _, p := range checkPermissions(name, id, j) {
			add("job %s: %s", id, p)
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
		if r := resolve(&j.RunsOn); r.Kind != yaml.ScalarNode || !runnerRE.MatchString(r.Value) || strings.Contains(r.Value, "latest") {
			add("job %s: runs-on must be one GitHub-hosted label with a fixed version", id)
		}
		for i, s := range j.Steps {
			if strings.Contains(s.Run, "${{") {
				add("job %s step %d: no ${{ }} inside run; pass the value through env", id, i+1)
			}
			if s.Uses == "" {
				continue
			}
			action, hash, _ := strings.Cut(s.Uses, "@")
			if !slices.Contains(allowedActions, action) {
				add("job %s step %d: %s is not an action we use", id, i+1, action)
			}
			if !hashRE.MatchString(hash) {
				add("job %s step %d: %s is not pinned by its full commit hash", id, i+1, s.Uses)
			}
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

// checkPermissions compares a job's permissions with the writers.
func checkPermissions(file, id string, j job) []string {
	p := resolve(&j.Permissions)
	if p.Kind != yaml.MappingNode {
		return []string{"list its permissions"}
	}
	var out, writes []string
	for i := 0; i+1 < len(p.Content); i += 2 {
		scope, level := p.Content[i].Value, resolve(p.Content[i+1]).Value
		switch level {
		case "read", "none":
		case "write":
			writes = append(writes, scope)
		default:
			out = append(out, fmt.Sprintf("permission %s: %q", scope, level))
		}
	}
	w, listed := writers[file][id]
	for _, scope := range writes {
		if !slices.Contains(w.perms, scope) {
			out = append(out, fmt.Sprintf("may not have %s: write (see writers in tools/workflowcheck)", scope))
		}
	}
	if !listed {
		return out
	}
	if env := resolve(&j.Environment); w.approval && (env.Kind != yaml.ScalarNode || env.Value != "release") {
		out = append(out, "needs environment: release (the approval)")
	}
	if w.after != "" && !slices.Contains(list(&j.Needs), w.after) {
		out = append(out, "must need the job "+w.after+", which comes after an approval")
	}
	if j.If != "" { // always() or failure() would run it although a job before it failed
		out = append(out, "a job that writes has no if:")
	}
	return out
}

// resolve follows a YAML alias (*name) to its anchor.
func resolve(n *yaml.Node) *yaml.Node {
	for n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	return n
}

// list is a value that may be one name, a list of names or a mapping by name (on:, needs:).
func list(n *yaml.Node) []string {
	var out []string
	switch n = resolve(n); n.Kind {
	case yaml.ScalarNode:
		out = append(out, n.Value)
	case yaml.SequenceNode:
		for _, c := range n.Content {
			out = append(out, resolve(c).Value)
		}
	case yaml.MappingNode:
		for i := 0; i < len(n.Content); i += 2 {
			out = append(out, resolve(n.Content[i]).Value)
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
