//go:build !windows

package workspace

import "os"

// On Unix platforms, os.ModeSymlink is already checked in Snapshot before calling
// isJunctionDir, so no redundant EvalSymlinks syscalls are needed per directory.
func isJunctionDir(_ string, _ os.DirEntry) bool {
	return false
}
