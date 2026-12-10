//go:build !windows

package persist

import (
	"errors"
	"os"
	"syscall"
)

func tryLockFile(f *os.File) (bool, error) {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return true, nil
		}
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return false, nil
		}
		return false, err
	}
}

func unlockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

func replaceFile(src, dst string) error {
	return os.Rename(src, dst)
}

// IsRetryableWriteError reports whether err is a transient sharing/permission write failure.
func IsRetryableWriteError(err error) bool {
	return errors.Is(err, os.ErrPermission)
}
