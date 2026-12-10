package persist

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
	"github.com/google/uuid"
)

// ErrLockTimeout is returned when an advisory file lock cannot be acquired before timeout.
var ErrLockTimeout = errors.New("timed out waiting for file lock")

func init() {
	secrets.SetFileLockFunc(func(lockPath string, fn func() error) error {
		return WithLock(lockPath, 5*time.Second, fn)
	})
}

// FileLock holds an exclusive OS-level advisory lock across processes.
type FileLock struct {
	file *os.File
}

// AcquireLock opens path and acquires a non-blocking exclusive advisory lock,
// polling every 50ms until timeout elapses. When timeout <= 0, tries once.
func AcquireLock(path string, timeout time.Duration) (*FileLock, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && info.Size() == 0 {
		_, _ = f.Write([]byte{0})
		_ = f.Sync()
	}
	deadline := time.Now().Add(timeout)
	for {
		ok, lerr := tryLockFile(f)
		if lerr != nil {
			_ = f.Close()
			return nil, lerr
		}
		if ok {
			return &FileLock{file: f}, nil
		}
		if timeout <= 0 || time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("%w: %s", ErrLockTimeout, path)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Release unlocks and closes the lock file.
func (l *FileLock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	uerr := unlockFile(l.file)
	cerr := l.file.Close()
	l.file = nil
	if uerr != nil {
		return uerr
	}
	return cerr
}

// WithLock acquires path's advisory lock, executes fn, and releases the lock.
func WithLock(path string, timeout time.Duration, fn func() error) error {
	lock, err := AcquireLock(path, timeout)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	return fn()
}

// AtomicWriteText redacts text and atomically replaces path using a temp file in the same directory.
func AtomicWriteText(path, text string) error {
	return atomicWriteRaw(path, []byte(secrets.RedactString(text)))
}

// AtomicWriteBytesRaw writes bytes atomically without redaction (use only for already-safe data).
func AtomicWriteBytesRaw(path string, data []byte) error {
	return atomicWriteRaw(path, data)
}

// AtomicWriteJSON recursively redacts payload and atomically writes indented UTF-8 JSON to path.
func AtomicWriteJSON(path string, payload any) error {
	data, err := secrets.RedactJSON(payload, true)
	if err != nil {
		return err
	}
	return atomicWriteRaw(path, data)
}

func atomicWriteRaw(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmpName := filepath.Join(dir, fmt.Sprintf("%s.%d.%s.tmp", filepath.Base(path), os.Getpid(), uuid.New().String()[:8]))
	f, err := os.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := replaceFile(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// ReadJSONMap reads a JSON object from path; missing or invalid files return nil without error.
func ReadJSONMap(path string) map[string]any {
	raw, err := os.ReadFile(path)
	if err != nil || !utf8.Valid(raw) {
		return nil
	}
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&out); err != nil {
		return nil
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil
	}
	return out
}

// ReadJSONStrict reads and decodes a single valid UTF-8 JSON value into dst.
// Returns (false, nil) if the file does not exist.
func ReadJSONStrict(path string, dst any) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if !utf8.Valid(raw) {
		return true, errors.New("file is not valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return true, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return true, errors.New("trailing data after JSON value")
	}
	return true, nil
}

// QuarantineCorrupt renames an unreadable or incompatible file to <name>.corrupt-<YYYYMMDD-HHMMSS>-<8hex>.
func QuarantineCorrupt(path string) (string, error) {
	stamp := time.Now().Format("20060102-150405")
	suffix := uuid.New().String()[:8]
	quarantine := filepath.Join(filepath.Dir(path), fmt.Sprintf("%s.corrupt-%s-%s", filepath.Base(path), stamp, suffix))
	if err := replaceFile(path, quarantine); err != nil {
		return "", err
	}
	return quarantine, nil
}
