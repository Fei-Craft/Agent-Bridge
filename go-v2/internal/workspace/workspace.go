package workspace

import (
	"errors"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

// FileMeta records mtime_ns and file size for fast turn-scoped diffing.
type FileMeta struct {
	MtimeNS int64
	Size    int64
}

var SkipDirNames = map[string]bool{
	".git":          true,
	".sessions":     true,
	"node_modules":  true,
	".venv":         true,
	"venv":          true,
	"__pycache__":   true,
	".pytest_cache": true,
	".mypy_cache":   true,
	".tox":          true,
	"dist":          true,
	"build":         true,
	"target":        true,
	".next":         true,
	".nuxt":         true,
	".turbo":        true,
	".cache":        true,
	".ruff_cache":   true,
	".gradle":       true,
	".idea":         true,
	"coverage":      true,
	".parcel-cache": true,
	".svelte-kit":   true,
	".terraform":    true,
	".agent-bridge": true,
}

func isSkippedDir(name string) bool {
	if SkipDirNames[name] {
		return true
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return SkipDirNames[strings.ToLower(name)]
	}
	return false
}

var pathKeys = map[string]bool{
	"path":         true,
	"oldPath":      true,
	"file":         true,
	"filePath":     true,
	"file_path":    true,
	"targetFile":   true,
	"TargetFile":   true,
	"AbsolutePath": true,
	"absolutePath": true,
}

// Snapshot maps POSIX-relative paths under cwd to (mtime_ns, size).
// Skips SkipDirNames at any depth, symlink files/dirs, and Windows junctions.
func Snapshot(cwd string) map[string]FileMeta {
	found := map[string]FileMeta{}
	info, err := os.Stat(cwd)
	if err != nil || !info.IsDir() {
		return found
	}
	root, err := filepath.Abs(cwd)
	if err != nil {
		root = filepath.Clean(cwd)
	}
	stack := []string{root}
	for len(stack) > 0 {
		current := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		entries, err := os.ReadDir(current)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			full := filepath.Join(current, entry.Name())
			mode := entry.Type()
			if mode&os.ModeSymlink != 0 {
				continue
			}
			if mode.IsDir() {
				if isSkippedDir(entry.Name()) || isJunctionDir(full, entry) {
					continue
				}
				stack = append(stack, full)
				continue
			}
			if mode.IsRegular() {
				st, err := os.Lstat(full)
				if err != nil || !st.Mode().IsRegular() {
					continue
				}
				rel, rerr := filepath.Rel(root, full)
				if rerr != nil {
					continue
				}
				found[filepath.ToSlash(rel)] = FileMeta{MtimeNS: st.ModTime().UnixNano(), Size: st.Size()}
			}
		}
	}
	return found
}

func ChangedSince(cwd string, before map[string]FileMeta) []string {
	after := Snapshot(cwd)
	changed := map[string]struct{}{}
	for rel, meta := range after {
		if prev, ok := before[rel]; !ok || prev != meta {
			changed[rel] = struct{}{}
		}
	}
	for rel := range before {
		if _, ok := after[rel]; !ok {
			changed[rel] = struct{}{}
		}
	}
	out := make([]string, 0, len(changed))
	for rel := range changed {
		out = append(out, rel)
	}
	sort.Strings(out)
	return out
}

// ClassifyChangedPaths splits reported paths into (inside-cwd relative POSIX paths,
// outside-cwd absolute POSIX paths). Escapes are never silently folded into inside paths.
func ClassifyChangedPaths(cwd string, rawPaths []string) (inside []string, outside []string) {
	root := resolveClean(cwd)
	seenIn := map[string]bool{}
	seenOut := map[string]bool{}
	inside = []string{}
	outside = []string{}
	for _, raw := range rawPaths {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		rel, out := classifyOne(raw, root)
		if rel != "" && !ignoredRel(rel) && !seenIn[rel] {
			seenIn[rel] = true
			inside = append(inside, rel)
		} else if out != "" && !seenOut[out] {
			seenOut[out] = true
			outside = append(outside, out)
		}
	}
	return inside, outside
}

func MergeFilesChanged(cwd string, reported []string, before map[string]FileMeta) (inside []string, outside []string) {
	inside, outside = ClassifyChangedPaths(cwd, reported)
	inSet := make(map[string]bool, len(inside))
	for _, rel := range inside {
		inSet[rel] = true
	}
	for _, rel := range ChangedSince(cwd, before) {
		if !inSet[rel] {
			inside = append(inside, rel)
		}
	}
	return inside, outside
}

func resolveClean(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.Clean(p)
	}
	if real, err := resolveSymlinksStrictFalse(abs); err == nil {
		return real
	}
	return abs
}

var errSymlinkLoop = errors.New("too many levels of symbolic links")

// resolveSymlinksStrictFalse resolves symlinks component-by-component BEFORE collapsing "..",
// and follows dangling symlinks via os.Readlink (matching Python Path.resolve(strict=False)).
// Returns real errors on symlink loops or permission errors rather than silently masking escapes.
func resolveSymlinksStrictFalse(rawAbs string) (string, error) {
	const maxSymlinkHops = 40
	vol := filepath.VolumeName(rawAbs)
	rest := strings.TrimPrefix(rawAbs, vol)
	base := vol + string(os.PathSeparator)
	parts := splitPathParts(rest)

	hops := 0
	cur := base
	for len(parts) > 0 {
		seg := parts[0]
		parts = parts[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, seg)
		info, err := os.Lstat(next)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// Non-existent trailing component: continue processing remaining segments
				// lexically on top of the resolved prefix (so later ".." still works).
				cur = next
				continue
			}
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxSymlinkHops {
				return "", errSymlinkLoop
			}
			target, rerr := os.Readlink(next)
			if rerr != nil {
				return "", rerr
			}
			var targetParts []string
			if filepath.IsAbs(target) || isWindowsRootOrDriveRelative(target) {
				tVol := filepath.VolumeName(target)
				tRest := strings.TrimPrefix(target, tVol)
				if tVol == "" && vol != "" {
					tVol = vol
				}
				cur = tVol + string(os.PathSeparator)
				targetParts = splitPathParts(tRest)
			} else {
				targetParts = splitPathParts(target)
			}
			parts = append(targetParts, parts...)
			continue
		}
		cur = next
	}
	return filepath.Clean(cur), nil
}

func splitPathParts(p string) []string {
	var out []string
	start := 0
	for i := 0; i < len(p); i++ {
		if p[i] == '/' || (runtime.GOOS == "windows" && p[i] == '\\') {
			if i > start {
				out = append(out, p[start:i])
			}
			start = i + 1
		}
	}
	if start < len(p) {
		out = append(out, p[start:])
	}
	return out
}

func isWindowsRootOrDriveRelative(p string) bool {
	if runtime.GOOS != "windows" || p == "" {
		return false
	}
	if p[0] == '\\' || p[0] == '/' {
		return true
	}
	// Drive-relative path like "D:secret.txt" (not absolute, not inside cwd!).
	if len(p) >= 2 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' {
		return true
	}
	return false
}

func parseFileURI(raw string) string {
	if !strings.HasPrefix(strings.ToLower(raw), "file://") {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		text := raw[7:]
		if unesc, uerr := url.PathUnescape(text); uerr == nil {
			text = unesc
		}
		if strings.HasPrefix(text, "/") && len(text) >= 3 && text[2] == ':' {
			text = text[1:]
		}
		return text
	}
	p := u.Path
	if unesc, uerr := url.PathUnescape(u.EscapedPath()); uerr == nil && unesc != "" {
		p = unesc
	}
	// Strip localhost host; preserve UNC host on Windows.
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		if runtime.GOOS == "windows" {
			return `\\` + u.Host + filepath.FromSlash(p)
		}
		return "/" + u.Host + p
	}
	if strings.HasPrefix(p, "/") && len(p) >= 3 && p[2] == ':' {
		p = p[1:]
	}
	return p
}

func classifyOne(raw, root string) (insideRel, outsideAbs string) {
	text := parseFileURI(strings.TrimSpace(raw))
	if text == "" {
		return "", ""
	}
	// Reject Windows root-relative (\Windows\...) or drive-relative (D:foo) paths as outside cwd
	// when not explicitly resolved inside root.
	isAbs := filepath.IsAbs(text)
	if !isAbs && isWindowsRootOrDriveRelative(text) {
		absWin, err := filepath.Abs(text)
		if err != nil {
			return "", filepath.ToSlash(text)
		}
		text = absWin
		isAbs = true
	}

	// Build raw (UN-cleaned!) path so component-by-component symlink resolution runs BEFORE ".." collapses.
	var candidate string
	if isAbs {
		candidate = text
	} else {
		candidate = strings.TrimRight(root, `/\`) + string(os.PathSeparator) + text
	}
	resolved, err := resolveSymlinksStrictFalse(candidate)
	if err == nil {
		rel, rerr := filepath.Rel(root, resolved)
		if rerr != nil {
			return "", filepath.ToSlash(resolved)
		}
		posixRel := filepath.ToSlash(rel)
		if posixRel == ".." || strings.HasPrefix(posixRel, "../") || filepath.IsAbs(rel) {
			return "", filepath.ToSlash(resolved)
		}
		if posixRel == "." || posixRel == "" {
			return "", ""
		}
		return posixRel, ""
	}
	// On symlink loop or permission error, fail closed: treat as outside cwd so escapes are never hidden.
	if isAbs {
		return "", filepath.ToSlash(filepath.Clean(text))
	}
	posix := path.Clean(filepath.ToSlash(text))
	if posix == ".." || strings.HasPrefix(posix, "../") {
		return "", filepath.ToSlash(filepath.Clean(filepath.Join(root, text)))
	}
	return "", filepath.ToSlash(filepath.Clean(filepath.Join(root, text)))
}

func ignoredRel(rel string) bool {
	parts := strings.Split(rel, "/")
	if len(parts) <= 1 {
		return false
	}
	for _, part := range parts[:len(parts)-1] {
		if isSkippedDir(part) {
			return true
		}
	}
	return false
}

// CollectUpdatePaths recursively collects path strings from ACP update maps/slices.
func CollectUpdatePaths(obj any, into map[string]struct{}) {
	switch v := obj.(type) {
	case map[string]any:
		for k, val := range v {
			if pathKeys[k] {
				if s, ok := val.(string); ok {
					if trimmed := strings.TrimSpace(s); trimmed != "" {
						into[trimmed] = struct{}{}
					}
				}
			} else {
				CollectUpdatePaths(val, into)
			}
		}
	case []any:
		for _, item := range v {
			CollectUpdatePaths(item, into)
		}
	}
}
