package persist_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/persist"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
)

func TestAdvisoryLockExclusionAndTimeout(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "test.lock")
	l1, err := persist.AcquireLock(lockPath, 0)
	if err != nil {
		t.Fatalf("AcquireLock l1: %v", err)
	}
	defer func() { _ = l1.Release() }()

	if _, err := persist.AcquireLock(lockPath, 120*time.Millisecond); !errors.Is(err, persist.ErrLockTimeout) {
		t.Fatalf("expected ErrLockTimeout on contended lock, got %v", err)
	}
	if err := l1.Release(); err != nil {
		t.Fatalf("Release l1: %v", err)
	}
	l2, err := persist.AcquireLock(lockPath, 0)
	if err != nil {
		t.Fatalf("AcquireLock l2 after release: %v", err)
	}
	_ = l2.Release()
}

func TestAtomicWriteRedactionAndQuarantine(t *testing.T) {
	secrets.ClearMemoryForTest()
	t.Cleanup(secrets.ClearMemoryForTest)

	tok, _ := secrets.GenerateToken("abw_")
	secrets.Remember("very-secret-credential-xyz")

	dir := t.TempDir()
	txtPath := filepath.Join(dir, "out.txt")
	if err := persist.AtomicWriteText(txtPath, "hello "+tok+" very-secret-credential-xyz"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(txtPath)
	if strings.Contains(string(raw), tok) || strings.Contains(string(raw), "very-secret-credential-xyz") {
		t.Fatalf("AtomicWriteText leaked secret: %s", raw)
	}

	jsonPath := filepath.Join(dir, "state.json")
	if err := persist.AtomicWriteJSON(jsonPath, map[string]any{"k": tok}); err != nil {
		t.Fatal(err)
	}
	jraw, _ := os.ReadFile(jsonPath)
	if strings.Contains(string(jraw), tok) {
		t.Fatalf("AtomicWriteJSON leaked token: %s", jraw)
	}

	qpath, err := persist.QuarantineCorrupt(jsonPath)
	if err != nil {
		t.Fatalf("QuarantineCorrupt: %v", err)
	}
	if !strings.Contains(filepath.Base(qpath), "state.json.corrupt-") {
		t.Fatalf("unexpected quarantine name: %s", qpath)
	}
	if _, err := os.Stat(jsonPath); !os.IsNotExist(err) {
		t.Fatal("original file should have been moved")
	}
	if _, err := os.Stat(qpath); err != nil {
		t.Fatalf("quarantine file missing: %v", err)
	}
}
