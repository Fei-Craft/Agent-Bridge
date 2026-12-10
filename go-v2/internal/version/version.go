package version

// Version, Commit, and Date are overridden at build time via -ldflags.
var (
	Version = "2.0.0-dev"
	Commit  = "none"
	Date    = "unknown"
)
