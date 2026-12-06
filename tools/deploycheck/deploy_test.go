// Package deploycheck tests the deployment example in deploy/ (docs/plans/phase-4.md §9).
package deploycheck

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "deploy", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

type service struct {
	Image       string            `yaml:"image"`
	User        string            `yaml:"user"`
	ReadOnly    bool              `yaml:"read_only"`
	Privileged  bool              `yaml:"privileged"`
	NetworkMode string            `yaml:"network_mode"`
	Ports       []any             `yaml:"ports"`
	CapAdd      []string          `yaml:"cap_add"`
	CapDrop     []string          `yaml:"cap_drop"`
	SecurityOpt []string          `yaml:"security_opt"`
	Networks    []string          `yaml:"networks"`
	Volumes     []string          `yaml:"volumes"`
	Environment map[string]string `yaml:"environment"`
}

func TestCompose(t *testing.T) {
	t.Parallel()
	var c struct {
		Services map[string]service `yaml:"services"`
		Networks map[string]struct {
			External bool `yaml:"external"`
		} `yaml:"networks"`
	}
	if err := yaml.Unmarshal([]byte(read(t, "compose.yaml")), &c); err != nil {
		t.Fatal(err)
	}
	s, ok := c.Services["quantumssl"]
	if !ok || len(c.Services) != 1 {
		t.Fatalf("services: %v, want only quantumssl (NPM forwards to that name)", c.Services)
	}
	for name, good := range map[string]bool{
		"no published port":              len(s.Ports) == 0 && s.NetworkMode == "",
		"only the external proxy net":    slices.Equal(s.Networks, []string{"proxy"}) && c.Networks["proxy"].External,
		"read-only root":                 s.ReadOnly,
		"not root":                       s.User == "65532:65532",
		"no privileges":                  !s.Privileged && len(s.CapAdd) == 0 && slices.Equal(s.CapDrop, []string{"ALL"}),
		"no new privileges":              slices.Equal(s.SecurityOpt, []string{"no-new-privileges:true"}),
		"one volume, no host folder":     slices.Equal(s.Volumes, []string{"data:/var/lib/quantumssl"}),
		"the image must be set":          strings.HasPrefix(s.Image, "${QUANTUMSSL_IMAGE:?"),
		"public mode with a token":       s.Environment["QUANTUMSSL_MODE"] == "public" && s.Environment["QUANTUMSSL_AUTH_MODE"] == "token",
		"targets may be left unlimited":  s.Environment["QUANTUMSSL_ALLOWED_TARGETS"] == "${QUANTUMSSL_ALLOWED_TARGETS:-}",
		"the data folder is the volume":  s.Environment["QUANTUMSSL_DATA_DIR"] == "/var/lib/quantumssl",
		"private targets are not turned": s.Environment["QUANTUMSSL_ALLOW_PRIVATE"] == "",
	} {
		if !good {
			t.Errorf("compose.yaml: %s: not so", name)
		}
	}
	for _, k := range []string{"ADMIN_TOKEN", "PUBLIC_HOSTNAME", "ADMIN_CIDRS", "TRUSTED_PROXIES", "TRUSTED_EDGE", "DENY_CIDRS"} {
		if v := s.Environment["QUANTUMSSL_"+k]; !strings.HasPrefix(v, "${QUANTUMSSL_"+k+":?") {
			t.Errorf("QUANTUMSSL_%s is %q: it must be required (${…:?})", k, v)
		}
	}
}

// .env.example names every variable of compose.yaml, with placeholders only.
func TestEnvExample(t *testing.T) {
	t.Parallel()
	env := map[string]string{}
	for line := range strings.Lines(read(t, ".env.example")) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			k, v, _ := strings.Cut(line, "=")
			env[k] = v
		}
	}
	used := map[string]bool{}
	for _, m := range regexp.MustCompile(`\$\{([A-Z0-9_]+)`).FindAllStringSubmatch(read(t, "compose.yaml"), -1) {
		if m[1] == "NAME" { // the comment at the top
			continue
		}
		used[m[1]] = true
		if _, ok := env[m[1]]; !ok {
			t.Errorf("%s is not in .env.example", m[1])
		}
	}
	for k := range env {
		if !used[k] {
			t.Errorf("%s is in .env.example but not in compose.yaml", k)
		}
	}
	if env["QUANTUMSSL_ADMIN_TOKEN"] != "" {
		t.Error("the admin token must be empty in .env.example")
	}
	// Documentation addresses (RFC 5737, RFC 3849) and the example Docker network only.
	for _, m := range regexp.MustCompile(`\d+\.\d+\.\d+\.\d+`).FindAllString(read(t, ".env.example"), -1) {
		if !regexp.MustCompile(`^(192\.0\.2|198\.51\.100|203\.0\.113|172\.30\.0)\.`).MatchString(m) {
			t.Errorf("%s is not a documentation address", m)
		}
	}
}
