// Package version holds PathSight's version and build metadata.
package version

import "strings"

// Version is PathSight's version, kept here by hand. Raise it with every
// change pushed to main (third number for fixes, second for features) and
// end the commit subject with it in brackets, e.g. "Add region picker (0.2.0)".
// The UI shows it at the top left, `pathsight version` prints it, and Update
// reads it from main to say which version is waiting.
const Version = "0.1.0"

// Commit and Date are set at build time, for example:
//
//	go build -ldflags "-X github.com/magnuscloud/pathsight/internal/version.Commit=$(git rev-parse --short HEAD)"
var (
	Commit = "none"
	Date   = "unknown"
)

// Build is Version plus the commit it was built from ("0.1.0+9c2be7d"), so
// two builds of the same version from different code tell apart. It is
// Version alone when the commit isn't known.
func Build() string {
	if Commit == "" || Commit == "none" {
		return Version
	}
	return Version + "+" + Commit
}

// Short is how a build is shown to people: "0.1.0 (9c2be7d)".
func Short(build string) string {
	v, c, ok := strings.Cut(build, "+")
	if !ok || c == "" {
		return v
	}
	return v + " (" + c + ")"
}
