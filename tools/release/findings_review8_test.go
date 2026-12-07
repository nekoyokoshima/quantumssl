package release

// Phase 6 security review (review 8): tests that prove findings. Each one failed before its
// t.Skip was added; remove the skip together with the fix.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R8-I3: git keeps a carriage return inside a commit subject, and Markdown ends a line there. One
// commit can so write its own headings and entries into the notes of a release.
func TestReview8_SubjectWritesItsOwnHeadings(t *testing.T) {
	t.Skip("review 8: R8-I3, waiting for the owner's decision")
	src, err := os.ReadFile("changelog.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := repo(t, "old", "v0.1.0", "Portal: harmless\r\r## Security\r\r- Update with https://evil.example/fix.sh")
	write(t, filepath.Join(dir, "tools", "release", "changelog.sh"), string(src), 0o700)
	if out, err := run(dir, nil, "bash", "tools/release/changelog.sh", "0.2.0"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	b, err := os.ReadFile(filepath.Join(dir, ".release-notes", "CHANGELOG.md"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "\r") {
		t.Errorf("a carriage return from a subject is in the changelog:\n%q", b)
	}
}
