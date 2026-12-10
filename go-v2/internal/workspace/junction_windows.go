//go:build windows

package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func isJunctionDir(full string, entry os.DirEntry) bool {
	info, err := os.Lstat(full)
	if err != nil {
		return true
	}
	if sys, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
		if sys.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			parentReal, err1 := filepath.EvalSymlinks(filepath.Dir(full))
			real, err2 := filepath.EvalSymlinks(full)
			if err1 != nil || err2 != nil {
				return true
			}
			expected := filepath.Join(parentReal, entry.Name())
			return !strings.EqualFold(filepath.Clean(real), filepath.Clean(expected))
		}
	}
	return false
}
