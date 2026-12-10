package workspace_test

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workspace"
)

func TestSnapshotSkipsIgnoredDirsAndChangedSince(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "node_modules", "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "keep.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	before := workspace.Snapshot(dir)
	if _, hasGit := before[".git/HEAD"]; hasGit {
		t.Fatal("snapshot should skip .git")
	}

	// Mutate inside .git and node_modules (must be ignored), add new file, modify existing file.
	_ = os.WriteFile(filepath.Join(dir, ".git", "index"), []byte("x"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "node_modules", "pkg", "index.js"), []byte("x"), 0o644)
	time.Sleep(10 * time.Millisecond)
	_ = os.WriteFile(filepath.Join(dir, "keep.go"), []byte("package a\n// changed\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "added.txt"), []byte("hello"), 0o644)

	changed := workspace.ChangedSince(dir, before)
	if !slices.Contains(changed, "keep.go") || !slices.Contains(changed, "added.txt") {
		t.Fatalf("expected keep.go and added.txt in changed, got %v", changed)
	}
	for _, p := range changed {
		if filepath.HasPrefix(p, ".git") || filepath.HasPrefix(p, "node_modules") {
			t.Fatalf("ignored path leaked into changed: %q", p)
		}
	}
}

func TestClassifyChangedPathsOutsideCwdIsolation(t *testing.T) {
	root := t.TempDir()
	cwd := filepath.Join(root, "repo")
	outsideDir := filepath.Join(root, "secret")
	if err := os.MkdirAll(cwd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(outsideDir, "env.txt")
	_ = os.WriteFile(secretFile, []byte("secret"), 0o644)
	insideFile := filepath.Join(cwd, "src.go")
	_ = os.WriteFile(insideFile, []byte("package main"), 0o644)

	inputs := []string{
		"src.go",
		insideFile,
		"file://" + filepath.ToSlash(insideFile),
		"../secret/env.txt",
		secretFile,
		"file://" + filepath.ToSlash(secretFile),
	}

	if runtime.GOOS != "windows" {
		link := filepath.Join(cwd, "escape_link")
		if err := os.Symlink(secretFile, link); err == nil {
			inputs = append(inputs, link)
		}
	}

	inside, outside := workspace.ClassifyChangedPaths(cwd, inputs)
	if !slices.Equal(inside, []string{"src.go"}) {
		t.Fatalf("expected only [src.go] inside cwd, got %v", inside)
	}
	if len(outside) == 0 {
		t.Fatalf("expected escaped paths in outside, got %v", outside)
	}
	for _, p := range inside {
		if p == "escape_link" || p == "env.txt" {
			t.Fatalf("escaped path classified as inside: %q", p)
		}
	}
}

func TestC9SymlinkTraversalDanglingDotfileAndDotSnapshot(t *testing.T) {
	root := t.TempDir()
	cwd := filepath.Join(root, "repo")
	outsideDir := filepath.Join(root, "outside")
	outsideNested := filepath.Join(outsideDir, "nested")
	if err := os.MkdirAll(cwd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideNested, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(outsideDir, "secret.txt"), []byte("top-secret"), 0o644)
	_ = os.WriteFile(filepath.Join(cwd, ".env"), []byte("FOO=bar"), 0o644)

	// .env must NOT have its leading dot stripped.
	insideDot, outsideDot := workspace.ClassifyChangedPaths(cwd, []string{".env"})
	if !slices.Equal(insideDot, []string{".env"}) || len(outsideDot) != 0 {
		t.Fatalf(".env misclassified: inside=%v outside=%v", insideDot, outsideDot)
	}

	// Snapshot(".") must not panic.
	_ = workspace.Snapshot(".")

	if runtime.GOOS != "windows" {
		// Symlink sub -> <outside>/nested; sub/../secret.txt escapes to <outside>/secret.txt!
		if err := os.Symlink(outsideNested, filepath.Join(cwd, "sub")); err != nil {
			t.Fatal(err)
		}
		// Dangling symlink -> <outside>/new.txt (target doesn't exist yet) must also classify as outside!
		if err := os.Symlink(filepath.Join(outsideDir, "new.txt"), filepath.Join(cwd, "dangling")); err != nil {
			t.Fatal(err)
		}
		// Symlinked directory with new child file inside outside target
		inside, outside := workspace.ClassifyChangedPaths(cwd, []string{
			"sub/../secret.txt",
			"dangling",
			"sub/brand_new.txt",
		})
		if len(inside) != 0 {
			t.Fatalf("C9 escape leaked into inside: inside=%v outside=%v", inside, outside)
		}
		if len(outside) != 3 {
			t.Fatalf("expected all 3 escaped paths in outside, got %v", outside)
		}
	}
}
