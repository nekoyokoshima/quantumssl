// Command covercheck enforces the per-package coverage gates in spec/TESTING.md §7.
//
//	go test -coverprofile=cover.out ./... && go run -modfile=tools/go.mod ./tools/covercheck cover.out
package main

import (
	"bufio"
	"fmt"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
)

const module = "github.com/nekoyokoshima/quantumssl/"

// thresholds from spec/TESTING.md §7; anything else needs 75%.
var thresholds = map[string]float64{
	"internal/rules":       95,
	"internal/rating":      95,
	"internal/certs":       85,
	"internal/tlsprobe":    85,
	"internal/server":      85,
	"internal/server/ssrf": 85, // plan §15
	"internal/report":      85, // plan 3b §17
}

const defaultThreshold = 75

type counts struct{ total, covered int }

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: covercheck cover.out")
		os.Exit(2)
	}
	f, err := os.Open(os.Args[1]) // #nosec G304 G703 -- the profile path is this tool's own CLI argument, set by CI
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	defer f.Close()
	// Blocks can appear more than once (one line per test binary); count each block once.
	type block struct{ stmts, hit int }
	blocks := map[string]*block{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "mode:") || line == "" {
			continue
		}
		fields := strings.Fields(line) // file:start,end numStmts count
		if len(fields) != 3 {
			continue
		}
		n, _ := strconv.Atoi(fields[1])
		c, _ := strconv.Atoi(fields[2])
		b, ok := blocks[fields[0]]
		if !ok {
			b = &block{stmts: n}
			blocks[fields[0]] = b
		}
		if c > 0 {
			b.hit = 1
		}
	}
	pkgs := map[string]*counts{}
	for k, b := range blocks {
		file := k[:strings.LastIndex(k, ":")]
		pkg := strings.TrimPrefix(path.Dir(file), module)
		if pkgs[pkg] == nil {
			pkgs[pkg] = &counts{}
		}
		pkgs[pkg].total += b.stmts
		pkgs[pkg].covered += b.stmts * b.hit
	}
	names := make([]string, 0, len(pkgs))
	for p := range pkgs {
		names = append(names, p)
	}
	sort.Strings(names)
	failed := false
	for _, p := range names {
		c := pkgs[p]
		if c.total == 0 {
			continue
		}
		pct := 100 * float64(c.covered) / float64(c.total)
		want, ok := thresholds[p]
		if !ok {
			want = defaultThreshold
		}
		status := "ok"
		if pct < want {
			status, failed = "FAIL", true
		}
		fmt.Printf("%-4s %-28s %5.1f%% (gate %.0f%%)\n", status, p, pct, want)
	}
	if failed {
		os.Exit(1)
	}
}
