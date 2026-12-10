package logging

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
)

const (
	maxLogBytes = 2_000_000
	backupCount = 3
)

type rotatingRedactingWriter struct {
	mu      sync.Mutex
	home    string
	curPath string
	file    *os.File
	size    int64
	tee     io.Writer
	closed  bool
}

func (w *rotatingRedactingWriter) Write(p []byte) (int, error) {
	cleaned := []byte(secrets.RedactString(string(p)))
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.tee != nil {
		_, _ = w.tee.Write(cleaned)
	}
	if w.closed || w.home == "" {
		return len(p), nil
	}
	targetPath := paths.LogPath(w.home)
	if w.file != nil && targetPath != w.curPath {
		_ = w.file.Close()
		w.file = nil
		w.size = 0
	}
	if w.file == nil {
		_ = os.MkdirAll(filepath.Dir(targetPath), 0o700)
		f, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return len(p), nil
		}
		st, _ := f.Stat()
		w.file = f
		w.curPath = targetPath
		if st != nil {
			w.size = st.Size()
		} else {
			w.size = 0
		}
	}
	if w.size+int64(len(cleaned)) > maxLogBytes {
		_ = w.file.Close()
		w.file = nil
		for i := backupCount - 1; i >= 1; i-- {
			_ = os.Rename(fmt.Sprintf("%s.%d", w.curPath, i), fmt.Sprintf("%s.%d", w.curPath, i+1))
		}
		flags := os.O_CREATE | os.O_WRONLY | os.O_TRUNC
		if rerr := os.Rename(w.curPath, w.curPath+".1"); rerr != nil {
			// On Windows when another process holds the log open, do NOT wipe the live log with O_TRUNC.
			flags = os.O_CREATE | os.O_WRONLY | os.O_APPEND
		}
		f, err := os.OpenFile(w.curPath, flags, 0o600)
		if err != nil {
			return len(p), nil
		}
		w.file = f
		if flags&os.O_TRUNC != 0 {
			w.size = 0
		} else if st, serr := f.Stat(); serr == nil {
			w.size = st.Size()
		}
	}
	n, _ := w.file.Write(cleaned)
	w.size += int64(n)
	return len(p), nil
}

var (
	setupMu   sync.Mutex
	activeLog *rotatingRedactingWriter
)

// Setup configures slog with secret redaction writing to stderr and <home>/logs/bridge-YYYYMMDD.log.
// Re-calling Setup with a new home cleanly closes the previous file and switches targets.
func Setup(home string) {
	if home == "" {
		home = paths.BridgeHome()
	} else {
		home = paths.ResolvePath(home)
	}
	setupMu.Lock()
	defer setupMu.Unlock()
	if activeLog != nil {
		activeLog.mu.Lock()
		if activeLog.file != nil {
			_ = activeLog.file.Close()
			activeLog.file = nil
		}
		activeLog.home = home
		activeLog.curPath = ""
		activeLog.size = 0
		activeLog.closed = false
		activeLog.mu.Unlock()
		return
	}
	activeLog = &rotatingRedactingWriter{
		home: home,
		tee:  os.Stderr,
	}
	h := slog.NewTextHandler(activeLog, &slog.HandlerOptions{Level: slog.LevelInfo})
	slog.SetDefault(slog.New(h))
}

// Close closes the log file handle and prevents lazy re-opening until Setup is called again.
func Close() {
	setupMu.Lock()
	w := activeLog
	setupMu.Unlock()
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
}
