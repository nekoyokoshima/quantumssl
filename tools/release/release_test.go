// Package release tests the release scripts in this folder without the network: in throwaway git
// repositories, and with a fake gh and docker (review 7).
package release

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func script(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func write(t *testing.T, path, data string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}

func run(dir string, env []string, args ...string) (string, error) {
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir, cmd.Env = dir, append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// repo is a git repository with one commit per name; "v…" names tag the commit before them.
func repo(t *testing.T, history ...string) string {
	t.Helper()
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		if out, err := run(dir, []string{"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null"},
			append([]string{"git", "-c", "user.name=t", "-c", "user.email=t@example.invalid"}, args...)...); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q", "-b", "main")
	for _, h := range history {
		if strings.HasPrefix(h, "v") {
			git("tag", h)
		} else {
			git("commit", "-q", "--allow-empty", "-m", h)
		}
	}
	return dir
}

// R7-F5: the notes of a final version go back to the previous final version, not to the last -rc.
func TestChangelog(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile("changelog.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name    string
		history []string
		version string
		want    string
		commits string
	}{
		{"first release candidate", []string{"a", "b", "v0.1.0-rc.1"}, "0.1.0-rc.1", "First release.", "a b"},
		{"second release candidate", []string{"a", "v0.1.0-rc.1", "b", "v0.1.0-rc.2"}, "0.1.0-rc.2", "Changes since v0.1.0-rc.1:", "b"},
		{"first final version", []string{"a", "v0.1.0-rc.1", "b", "v0.1.0"}, "0.1.0", "First release.", "a b"},
		{"final version on the candidate's commit", []string{"a", "b", "v0.1.0-rc.1", "v0.1.0"}, "0.1.0", "First release.", "a b"},
		{"next final version", []string{"a", "v0.1.0", "b", "v0.2.0-rc.1", "c", "v0.2.0"}, "0.2.0", "Changes since v0.1.0:", "b c"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := repo(t, c.history...)
			write(t, filepath.Join(dir, "tools", "release", "changelog.sh"), string(src), 0o700)
			if out, err := run(dir, nil, "bash", "tools/release/changelog.sh", c.version); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			b, err := os.ReadFile(filepath.Join(dir, ".release-notes", "CHANGELOG.md"))
			if err != nil {
				t.Fatal(err)
			}
			var commits []string
			for line := range strings.Lines(string(b)) {
				if s, ok := strings.CutPrefix(line, "- "); ok {
					commits = append(commits, strings.Fields(s)[0])
				}
			}
			if !strings.Contains(string(b), c.want) || strings.Join(commits, " ") != c.commits {
				t.Errorf("want %q with commits %q, got:\n%s", c.want, c.commits, b)
			}
		})
	}
}

// The changelog is grouped by the word before the colon, without what users do not notice (G114).
func TestChangelogGroups(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile("changelog.sh")
	if err != nil {
		t.Fatal(err)
	}
	changelog := func(history ...string) string {
		dir := repo(t, history...)
		write(t, filepath.Join(dir, "tools", "release", "changelog.sh"), string(src), 0o700)
		var first string
		for range 2 { // the same commit gives the same file
			if out, err := run(dir, nil, "bash", "tools/release/changelog.sh", "0.2.0"); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			b, err := os.ReadFile(filepath.Join(dir, ".release-notes", "CHANGELOG.md"))
			if err != nil {
				t.Fatal(err)
			}
			if first != "" && first != string(b) {
				t.Fatalf("not the same twice:\n%s\n%s", first, b)
			}
			first = string(b)
		}
		return regexp.MustCompile(` \([0-9a-f]{12}\)`).ReplaceAllString(first, "")
	}
	got := changelog("old", "v0.1.0", "Deployment: an example", "Portal: your own pages", "Tests: gofmt", "CI: faster", "Docs: typo", "CLI: new flag",
		"Security: a fix", "Grades: a rule", "Reports: a column: wider", "Image: smaller", "Git: the same bytes", "No colon here", "Portal: \"quotes\" & $(echo x) `y` <b> %s \\\\n")
	want := `# QuantumSSL 0.2.0

Changes since v0.1.0:

## Security

- A fix

## Web portal

- Your own pages
- "quotes" & $(echo x) ` + "`y`" + ` <b> %s \\n

## Command-line tool

- New flag

## Grades and reports

- A rule
- A column: wider

## Installing and running

- An example
- Smaller

## Other changes

- Git: the same bytes
- No colon here
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if got := changelog("old", "v0.1.0", "Tests: only"); !strings.HasSuffix(got, "Changes since v0.1.0:\n\nNothing that users notice.\n") {
		t.Errorf("only tests: %s", got)
	}
}

// A version can have a written security note (tools/release/notes/<version>-security.md). It follows the
// commits under "Security", also in the version's candidates, and no other version gets it.
func TestChangelogSecurityNote(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile("changelog.sh")
	if err != nil {
		t.Fatal(err)
	}
	changelog := func(version, subject string) string {
		dir := repo(t, "old", "v0.1.0", subject)
		write(t, filepath.Join(dir, "tools", "release", "changelog.sh"), string(src), 0o700)
		write(t, filepath.Join(dir, "tools", "release", "notes", "0.2.0-security.md"), "Why: `$(echo x)` & \\n\r\n\n- one\n", 0o600)
		if out, err := run(dir, nil, "bash", "tools/release/changelog.sh", version); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		b, err := os.ReadFile(filepath.Join(dir, ".release-notes", "CHANGELOG.md"))
		if err != nil {
			t.Fatal(err)
		}
		_, body, _ := strings.Cut(regexp.MustCompile(` \([0-9a-f]{12}\)`).ReplaceAllString(string(b), ""), "\n\nChanges since v0.1.0:\n\n")
		return body
	}
	const note = "Why: `$(echo x)` & \\n\n\n- one\n"
	for _, c := range []struct{ name, version, subject, want string }{
		{"with a security commit", "0.2.0", "Security: a fix", "## Security\n\n- A fix\n\n" + note},
		{"without one, before the next heading", "0.2.0", "Portal: new", "## Security\n\n" + note + "\n## Web portal\n\n- New\n"},
		{"a candidate", "0.2.0-rc.1", "Security: a fix", "## Security\n\n- A fix\n\n" + note},
		{"another version", "0.2.1", "Security: a fix", "## Security\n\n- A fix\n"},
	} {
		if got := changelog(c.version, c.subject); got != c.want {
			t.Errorf("%s: got:\n%q\nwant:\n%q", c.name, got, c.want)
		}
	}
}

// releaseFiles writes the files of a version, with a Linux program that reports says.
func releaseFiles(t *testing.T, dir, version, says string) {
	t.Helper()
	var sums strings.Builder
	add := func(name, data string) {
		write(t, filepath.Join(dir, name), data, 0o600)
		h := sha256.Sum256([]byte(data))
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(h[:]), name)
	}
	add("CHANGELOG.md", "notes")
	for _, target := range []string{"darwin_amd64.tar.gz", "darwin_arm64.tar.gz", "linux_amd64.tar.gz", "linux_arm64.tar.gz", "windows_amd64.zip", "windows_arm64.zip"} {
		data := target
		if strings.HasPrefix(target, "linux") {
			var b strings.Builder
			gz := gzip.NewWriter(&b)
			tw := tar.NewWriter(gz)
			program := "#!/bin/sh\necho '" + says + "'\n"
			if err := tw.WriteHeader(&tar.Header{Name: "quantumssl", Mode: 0o755, Size: int64(len(program))}); err != nil {
				t.Fatal(err)
			}
			_, _ = tw.Write([]byte(program))
			_ = tw.Close()
			_ = gz.Close()
			data = b.String()
		}
		add("quantumssl_"+version+"_"+target, data)
		add("quantumssl_"+version+"_"+target+".sbom.json", "{}")
	}
	write(t, filepath.Join(dir, "checksums.txt"), sums.String(), 0o600)
}

// R7-F1: files of another version than the tag are refused, also when everything else is right.
func TestCheckFiles(t *testing.T) {
	t.Parallel()
	const good = "QuantumSSL 0.1.0 (commit abc, built now)"
	for _, c := range []struct {
		name, tag, version, says string
		edit                     func(dir string) error
		ok                       bool
		linux                    bool // needs the Linux program
	}{
		{"good", "v0.1.0", "0.1.0", good, nil, true, false},
		{"the candidate built again for the final tag", "v0.1.0", "0.1.0-rc.1", good, nil, false, false},
		{"another version in the program", "v0.1.0", "0.1.0", "QuantumSSL 0.1.0-rc.1 (commit abc, built now)", nil, false, true},
		{"another commit in the program", "v0.1.0", "0.1.0", "QuantumSSL 0.1.0 (commit def, built now)", nil, false, true},
		{"a missing archive", "v0.1.0", "0.1.0", good, func(d string) error { return os.Remove(filepath.Join(d, "quantumssl_0.1.0_windows_arm64.zip")) }, false, false},
		{"an extra archive", "v0.1.0", "0.1.0", good, func(d string) error {
			return os.WriteFile(filepath.Join(d, "quantumssl_0.1.0_linux_riscv64.tar.gz"), []byte("x"), 0o600)
		}, false, false},
		{"a changed file", "v0.1.0", "0.1.0", good, func(d string) error { return os.WriteFile(filepath.Join(d, "CHANGELOG.md"), []byte("x"), 0o600) }, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			if c.linux && runtime.GOOS != "linux" {
				t.Skip("the script runs the program on Linux only")
			}
			dir := t.TempDir()
			releaseFiles(t, dir, c.version, c.says)
			if c.edit != nil {
				if err := c.edit(dir); err != nil {
					t.Fatal(err)
				}
			}
			out, err := run(dir, nil, "bash", script(t, "check-files.sh"), c.tag, dir, "abc")
			if (err == nil) != c.ok {
				t.Errorf("err %v, want ok %v\n%s", err, c.ok, out)
			}
		})
	}
}

// fakeGH and fakeDocker keep their state in files under $STATE and write what they do to $STATE/log.
const fakeGH = `#!/usr/bin/env bash
set -euo pipefail
case "$1 $2" in
"release view") cat "$STATE/draft" ;;
"release download")
  while [ "$1" != --dir ]; do shift; done
  cp "$STATE"/release/* "$2/" ;;
"release edit")
  echo "publish $*" >>"$STATE/log"
  if [ -f "$STATE/fail-edit" ]; then exit 1; fi
  echo false >"$STATE/draft"
  if [ -d "$STATE/swapped" ]; then cp "$STATE"/swapped/* "$STATE/release/"; fi ;;
"api --paginate") cat "$STATE/published" ;;
"api repos"*) cat "$STATE/immutable" ;;
*) echo "fake gh: $*" >&2; exit 9 ;;
esac
`
const fakeDocker = `#!/usr/bin/env bash
set -euo pipefail
case "$3" in
create) echo "name ${5##*:}" >>"$STATE/log" ;;
inspect) echo sha256:tested ;;
*) exit 9 ;;
esac
`

// R7-F2 and R7-I1: the order is publish, check, name the image; "latest" is for the highest final
// version; a second run repairs a failed one.
func TestPublish(t *testing.T) {
	t.Parallel()
	file := func(name, data string) func(string) error {
		return func(state string) error {
			p := filepath.Join(state, name)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				return err
			}
			return os.WriteFile(p, []byte(data), 0o600)
		}
	}
	const pub = "publish release edit %s --repo nekoyokoshima/quantumssl --draft=false --latest=%s"
	for _, c := range []struct {
		name, tag string
		edit      func(state string) error
		ok        bool
		want      []string // the log
	}{
		{"first final version", "v0.1.0", nil, true, []string{fmt.Sprintf(pub, "v0.1.0", "true"), "name 0.1.0", "name latest"}},
		{"release candidate", "v0.1.0-rc.1", nil, true, []string{fmt.Sprintf(pub, "v0.1.0-rc.1", "false"), "name 0.1.0-rc.1"}},
		{"above the others", "v0.10.0", file("published", "v0.9.0\nv0.2.0\n"), true, []string{fmt.Sprintf(pub, "v0.10.0", "true"), "name 0.10.0", "name latest"}},
		{"below a published version", "v0.9.1", file("published", "v0.10.0\nv0.9.0\n"), true, []string{fmt.Sprintf(pub, "v0.9.1", "false"), "name 0.9.1"}},
		{"publishing fails: no image name", "v0.1.0", file("fail-edit", ""), false, []string{fmt.Sprintf(pub, "v0.1.0", "true")}},
		{"second run after the release was published", "v0.1.0", file("draft", "false\n"), true, []string{"name 0.1.0", "name latest"}},
		{"another file in the draft: not published", "v0.1.0", file("release/a.zip", "changed"), false, nil},
		{"an extra file in the draft: not published", "v0.1.0", file("release/extra.zip", "x"), false, nil},
		{"swapped while publishing: noticed, no image name", "v0.1.0", file("swapped/a.zip", "changed"), false, []string{fmt.Sprintf(pub, "v0.1.0", "true")}},
		{"not immutable: no image name", "v0.1.0", file("immutable", "false\n"), false, []string{fmt.Sprintf(pub, "v0.1.0", "true")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			state, tested := filepath.Join(dir, "state"), filepath.Join(dir, "tested")
			for p, data := range map[string]string{"draft": "true\n", "published": "", "immutable": "true\n", "release/a.zip": "a", "release/checksums.txt": "c"} {
				write(t, filepath.Join(state, p), data, 0o600)
			}
			write(t, filepath.Join(tested, "a.zip"), "a", 0o600)
			write(t, filepath.Join(tested, "checksums.txt"), "c", 0o600)
			write(t, filepath.Join(dir, "bin", "gh"), fakeGH, 0o700)
			write(t, filepath.Join(dir, "bin", "docker"), fakeDocker, 0o700)
			if c.edit != nil {
				if err := c.edit(state); err != nil {
					t.Fatal(err)
				}
			}
			out, err := run(dir, []string{"STATE=" + state, "PATH=" + filepath.Join(dir, "bin") + ":" + os.Getenv("PATH")},
				"bash", script(t, "publish.sh"), c.tag, tested, "ghcr.io/example/x", "sha256:tested")
			if (err == nil) != c.ok {
				t.Errorf("err %v, want ok %v\n%s", err, c.ok, out)
			}
			b, _ := os.ReadFile(filepath.Join(state, "log"))
			if got, want := strings.TrimSpace(string(b)), strings.Join(c.want, "\n"); got != want {
				t.Errorf("did:\n%s\nwant:\n%s\n%s", got, want, out)
			}
		})
	}
}

// What the release workflow and the archives must say (R7-F1, F3, F4).
func TestReleaseFilesSay(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		file, text string
		want       bool
	}{
		{".github/workflows/release.yml", "GORELEASER_CURRENT_TAG: ${{ github.ref_name }}", true},
		{".github/workflows/release.yml", `tools/release/check-files.sh "$GITHUB_REF_NAME" dist "$GITHUB_SHA"`, true},
		{".github/workflows/release.yml", "retention-days: 30", true},
		{".goreleaser.yaml", "preflight: {fail_on_error: true}", true},
		{".goreleaser.yaml", "draft: true", true},
		{"README.md", "no release yet", false},
		{"README.md", "https://github.com/nekoyokoshima/quantumssl/releases", true},
	} {
		b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(c.file)))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), c.text) != c.want {
			t.Errorf("%s: %q: want it there: %v", c.file, c.text, c.want)
		}
	}
}
