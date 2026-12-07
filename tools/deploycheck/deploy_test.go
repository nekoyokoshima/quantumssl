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

// The only keys the compose file may use: anything else (ports, privileged, cap_add, network_mode,
// pid, ipc, devices, volumes_from, …) is refused by the strict decoder (review 7, R7-I2).
type composeFile struct {
	Name     string             `yaml:"name"`
	Services map[string]service `yaml:"services"`
	Networks map[string]struct {
		External bool `yaml:"external"`
	} `yaml:"networks"`
	Volumes map[string]struct{} `yaml:"volumes"`
}

type service struct {
	Image           string            `yaml:"image"`
	ContainerName   string            `yaml:"container_name"`
	Restart         string            `yaml:"restart"`
	StopGracePeriod string            `yaml:"stop_grace_period"`
	User            string            `yaml:"user"`
	ReadOnly        bool              `yaml:"read_only"`
	CapDrop         []string          `yaml:"cap_drop"`
	SecurityOpt     []string          `yaml:"security_opt"`
	MemLimit        string            `yaml:"mem_limit"`
	PidsLimit       int               `yaml:"pids_limit"`
	Tmpfs           []string          `yaml:"tmpfs"`
	Volumes         []string          `yaml:"volumes"`
	Networks        []string          `yaml:"networks"`
	DNS             []string          `yaml:"dns"`
	Environment     map[string]string `yaml:"environment"`
	Logging         struct {
		Driver  string            `yaml:"driver"`
		Options map[string]string `yaml:"options"`
	} `yaml:"logging"`
}

// check returns what is wrong with a compose file.
func check(src string) []string {
	var c composeFile
	d := yaml.NewDecoder(strings.NewReader(src))
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil {
		return []string{err.Error()}
	}
	s, ok := c.Services["quantumssl"]
	if !ok || len(c.Services) != 1 {
		return []string{"the only service must be quantumssl: NPM forwards to that name"}
	}
	var out []string
	want := func(good bool, what string) {
		if !good {
			out = append(out, what)
		}
	}
	want(slices.Equal(s.Networks, []string{"proxy"}) && len(c.Networks) == 1 && c.Networks["proxy"].External, "only the external network proxy")
	want(s.ReadOnly, "read_only: true")
	want(s.User == "65532:65532", "not root: user 65532:65532")
	want(slices.Equal(s.CapDrop, []string{"ALL"}), "cap_drop: [ALL]")
	want(slices.Equal(s.SecurityOpt, []string{"no-new-privileges:true"}), "no-new-privileges")
	want(slices.Equal(s.Volumes, []string{"data:/var/lib/quantumssl", "./pages:/srv/pages:ro"}), "one writable volume, and the pages read-only")
	want(len(s.Tmpfs) == 1 && strings.HasPrefix(s.Tmpfs[0], "/tmp:") && strings.Contains(s.Tmpfs[0], "noexec"), "only /tmp in memory, noexec")
	want(s.MemLimit != "" && s.PidsLimit > 0, "memory and process limits")
	want(strings.HasPrefix(s.Image, "${QUANTUMSSL_IMAGE:?"), "the image must be set")
	want(s.Environment["QUANTUMSSL_MODE"] == "public" && s.Environment["QUANTUMSSL_AUTH_MODE"] == "token", "public mode with a token")
	want(s.Environment["QUANTUMSSL_DATA_DIR"] == "/var/lib/quantumssl", "the data folder is the volume")
	want(s.Environment["QUANTUMSSL_PAGES_DIR"] == "/srv/pages", "the operator's own pages")
	want(s.Environment["QUANTUMSSL_ALLOW_PRIVATE"] == "", "no private targets")
	for _, k := range []string{"ADMIN_TOKEN", "PUBLIC_HOSTNAME", "ADMIN_CIDRS", "TRUSTED_PROXIES", "TRUSTED_EDGE", "DENY_CIDRS"} {
		want(strings.HasPrefix(s.Environment["QUANTUMSSL_"+k], "${QUANTUMSSL_"+k+":?"), "QUANTUMSSL_"+k+" must be required (${…:?})")
	}
	return out
}

func TestCompose(t *testing.T) {
	t.Parallel()
	src := read(t, "compose.yaml")
	if got := check(src); len(got) != 0 {
		t.Fatalf("compose.yaml: %v", got)
	}
	const at = "    restart: unless-stopped\n"
	for _, c := range []struct{ old, new string }{
		{at, at + "    ports: [\"8080:8080\"]\n"},
		{at, at + "    privileged: true\n"},
		{at, at + "    cap_add: [NET_ADMIN]\n"},
		{at, at + "    network_mode: host\n"},
		{at, at + "    pid: host\n"},
		{at, at + "    ipc: host\n"},
		{at, at + "    devices: [/dev/kmsg]\n"},
		{at, at + "    volumes_from: [other]\n"},
		{"read_only: true", "read_only: false"},
		{"\"65532:65532\"", "\"0:0\""},
		{"- data:/var/lib/quantumssl", "- /:/var/lib/quantumssl"},
		{"- ./pages:/srv/pages:ro", "- ./pages:/srv/pages"},
		{"QUANTUMSSL_PAGES_DIR: /srv/pages", "QUANTUMSSL_PAGES_DIR: \"\""},
		{"cap_drop: [ALL]", "cap_drop: [NET_RAW]"},
		{"${QUANTUMSSL_DENY_CIDRS:?", "${QUANTUMSSL_DENY_CIDRS:-"},
		{"${QUANTUMSSL_ADMIN_TOKEN:?", "${QUANTUMSSL_ADMIN_TOKEN:-"},
		{"    external: true", "    external: false"},
	} {
		if !strings.Contains(src, c.old) {
			t.Fatalf("test case: %q is not in compose.yaml", c.old)
		}
		if got := check(strings.Replace(src, c.old, c.new, 1)); len(got) == 0 {
			t.Errorf("accepted: %s", strings.TrimSpace(strings.TrimPrefix(c.new, at)))
		}
	}
}

// NPM behind a CDN takes the visitor's address from a header that visitors can write, unless the
// example's first line is there; and compose.yaml points to it.
func TestNPMExample(t *testing.T) {
	t.Parallel()
	var rules []string
	for line := range strings.Lines(read(t, "npm-advanced.conf")) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			rules = append(rules, line)
		}
	}
	if !slices.Contains(rules, "set_real_ip_from 127.0.0.1;") || strings.Count(strings.Join(rules, "\n"), "set_real_ip_from") != 1 {
		t.Error("only the direct connection may say who the visitor is")
	}
	allow := slices.IndexFunc(rules, func(r string) bool { return strings.HasPrefix(r, "allow ") })
	if deny := slices.Index(rules, "deny all;"); allow < 0 || deny < allow {
		t.Error("only the CDN may connect: allow …, then deny all")
	}
	for _, r := range rules {
		if strings.HasPrefix(r, "allow ") && !regexp.MustCompile(`^allow (198\.51\.100\.0/24|2001:db8:100::/48);$`).MatchString(r) {
			t.Errorf("%s: not a documentation address", r)
		}
	}
	if !strings.Contains(read(t, "compose.yaml"), "npm-advanced.conf") {
		t.Error("compose.yaml does not mention npm-advanced.conf")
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
