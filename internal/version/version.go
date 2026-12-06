// Package version holds build information, set with -ldflags at release time.
package version

import "runtime"

// Set by -ldflags "-X github.com/nekoyokoshima/quantumssl/internal/version.Version=..." etc.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// Info is the build information shown by `quantumssl version` and in every report.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	Date      string `json:"date"`
	GoVersion string `json:"go_version"`
}

// Get returns the build information.
func Get() Info {
	return Info{Version: Version, Commit: Commit, Date: Date, GoVersion: runtime.Version()}
}
