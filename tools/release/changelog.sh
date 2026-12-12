#!/usr/bin/env bash
# Writes .release-notes/CHANGELOG.md: the commits since the previous v* tag; for a final version, since
# the previous final version, so its notes do not stop at the last -rc. GoReleaser runs it
# before every build (its own changelog does not exist in snapshot mode), uses it as the text of
# the GitHub release, and adds it to checksums.txt and to the release's files.
# The word before the colon in a commit's subject decides its heading (CLAUDE.md); Tests:, CI: and
# Docs: are left out. Headings approved by the owner (G114). Control characters are dropped: a carriage
# return in a subject could write headings of its own (R8-I3).
# tools/release/notes/<version>-security.md, if there is one, follows the commits under "Security", for the
# version and its candidates: which flaws an update fixes, and whether users are affected (D-153).
set -euo pipefail
cd "$(dirname "$0")/../.."
version="${1:?usage: changelog.sh <version>}"
mkdir -p .release-notes
match=(--match 'v*')
if [[ "$version" != *-* ]]; then match+=(--exclude '*-*'); fi
notes="tools/release/notes/${version%%-*}-security.md"
note=""
if [ -f "$notes" ]; then note="$(LC_ALL=C tr -d '\000-\010\013-\037\177' <"$notes")"; fi
prev="$(git describe --tags --abbrev=0 "${match[@]}" 'HEAD^' 2>/dev/null || true)"
{
  echo "# QuantumSSL $version"
  echo
  if [ -n "$prev" ]; then echo "Changes since $prev:"; else echo "First release. Changes:"; fi
  echo
  git log --reverse --no-merges --abbrev=12 --format='%h %s' "${prev:+$prev..}HEAD" | LC_ALL=C tr -d '\000-\010\013-\037\177' | SECURITY_NOTE="$note" LC_ALL=C awk '
    BEGIN {
      n = split("Security|Web portal|Command-line tool|Grades and reports|Installing and running|Other changes", heading, "|")
      group["Security"] = 1; group["Portal"] = 2; group["CLI"] = 3; group["Grades"] = 4; group["Reports"] = 4
      group["Deployment"] = 5; group["Release"] = 5; group["Image"] = 5
      group["Tests"] = group["CI"] = group["Docs"] = -1
    }
    {
      hash = $1; text = substr($0, length(hash) + 2); g = n
      colon = index(text, ": ")
      word = colon ? substr(text, 1, colon - 1) : ""
      if (word in group) {
        g = group[word]
        if (g < 0) next
        text = substr(text, colon + 2)
        text = toupper(substr(text, 1, 1)) substr(text, 2)
      }
      lines[g] = lines[g] "- " text " (" hash ")\n"
    }
    END {
      note = ENVIRON["SECURITY_NOTE"]
      if (note != "") lines[1] = lines[1] (lines[1] == "" ? "" : "\n") note "\n"
      for (g = 1; g <= n; g++) if (lines[g] != "") { printf "%s## %s\n\n%s", sep, heading[g], lines[g]; sep = "\n" }
      if (sep == "") print "Nothing that users notice."
    }'
} >.release-notes/CHANGELOG.md
