package secrets

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
)

const Service = "agent-bridge"

var (
	// ErrNotFound indicates the secret does not exist in the keyring backend.
	ErrNotFound = errors.New("secret not found")
	// ErrUnavailable indicates no secure keyring backend is usable.
	ErrUnavailable = errors.New("no secure keyring backend")

	tokenPattern = regexp.MustCompile(`(?:abh|abr|abu|abs|abw)_[A-Za-z0-9_-]{43}`)
	cbNameRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$`)
	jsonNumType  = reflect.TypeOf(json.Number(""))
)

// Backend represents a secure OS credential store (never plaintext on disk).
type Backend interface {
	Get(service, name string) (string, error)
	Set(service, name, value string) error
	Delete(service, name string) error
}

// LegacyMigrator is optionally implemented by Backends that can migrate v1 Python
// keyring entries (such as Windows WinVaultKeyring UTF-16LE credentials).
type LegacyMigrator interface {
	MigrateLegacy(service string, names []string, cleanLegacy bool) (migrated []string, skipped []string, err error)
}

var (
	mu         sync.RWMutex
	memory     = map[string]string{}
	known      = map[string]struct{}{}
	warned     = map[string]struct{}{}
	backend    Backend
	cbNamesMu  sync.Mutex
	fileLockMu sync.RWMutex
	fileLockFn func(lockPath string, fn func() error) error
)

func init() {
	backend = defaultBackend()
}

// SetFileLockFunc registers a cross-process file lock callback (wired by persist.init
// to avoid a secrets<->persist import cycle) used by Migrate when scrubbing state files.
func SetFileLockFunc(fn func(lockPath string, fn func() error) error) {
	fileLockMu.Lock()
	fileLockFn = fn
	fileLockMu.Unlock()
}

func withOptionalFileLock(lockPath string, fn func() error) error {
	fileLockMu.RLock()
	locker := fileLockFn
	fileLockMu.RUnlock()
	if locker != nil {
		return locker(lockPath, fn)
	}
	return fn()
}

// SetBackend overrides the active keyring backend (primarily for testing).
// Pass nil to reset to the platform default backend.
func SetBackend(b Backend) {
	mu.Lock()
	defer mu.Unlock()
	if b == nil {
		backend = defaultBackend()
	} else {
		backend = b
	}
}

// CurrentBackend returns the active keyring backend.
func CurrentBackend() Backend {
	mu.RLock()
	defer mu.RUnlock()
	return backend
}

// ClearMemoryForTest clears in-memory caches and known secrets for unit tests.
func ClearMemoryForTest() {
	mu.Lock()
	defer mu.Unlock()
	memory = map[string]string{}
	known = map[string]struct{}{}
	warned = map[string]struct{}{}
}

// ClearMemoryCache clears only the cached secret map (keeping known redaction entries).
func ClearMemoryCache() {
	mu.Lock()
	defer mu.Unlock()
	memory = map[string]string{}
}

// GenerateToken generates a 32-byte cryptographically random URL-safe token (43 chars)
// with the given prefix (e.g. "abw_", "abr_", "abu_", "abs_", or "").
func GenerateToken(prefix string) (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random token: %w", err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// Remember registers a secret value so recursive redaction removes it everywhere.
func Remember(value string) string {
	if value == "" {
		return value
	}
	mu.Lock()
	known[value] = struct{}{}
	mu.Unlock()
	return value
}

// Forget removes any known secret whose SHA-256 hex digest equals digest.
func Forget(digest string) {
	mu.Lock()
	defer mu.Unlock()
	for value := range known {
		if SHA256Hex(value) == digest {
			delete(known, value)
		}
	}
}

// SHA256Hex returns the lowercase hex SHA-256 digest of s.
func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func warnOnce(key, msg string) {
	mu.Lock()
	if _, ok := warned[key]; ok {
		mu.Unlock()
		return
	}
	warned[key] = struct{}{}
	mu.Unlock()
	slog.Warn(msg)
}

func jsonInnerNoEscape(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	out := strings.TrimSuffix(buf.String(), "\n")
	if len(out) >= 2 {
		return out[1 : len(out)-1]
	}
	return s
}

func encodeNonASCIIEscapes(inner string, upper bool) string {
	var out strings.Builder
	for _, r := range inner {
		if r > 0x7f {
			if r <= 0xffff {
				if upper {
					fmt.Fprintf(&out, `\u%04X`, r)
				} else {
					fmt.Fprintf(&out, `\u%04x`, r)
				}
			} else {
				r1, r2 := utf16.EncodeRune(r)
				if upper {
					fmt.Fprintf(&out, `\u%04X\u%04X`, r1, r2)
				} else {
					fmt.Fprintf(&out, `\u%04x\u%04x`, r1, r2)
				}
			}
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
}

func jsonInnerASCIINoEscape(s string, upper bool) string {
	return encodeNonASCIIEscapes(jsonInnerNoEscape(s), upper)
}

func jsonInnerASCIIHTML(s string, upper bool) string {
	b, _ := json.Marshal(s)
	if len(b) < 2 {
		return s
	}
	return encodeNonASCIIEscapes(string(b[1:len(b)-1]), upper)
}

func strconvQuoteInner(s string) string {
	q := strconv.Quote(s)
	if len(q) >= 2 {
		return q[1 : len(q)-1]
	}
	return s
}

func secretEncodedForms(secret string) []string {
	candidates := []string{
		secret,
		jsonInnerNoEscape(secret),
		jsonInnerASCIINoEscape(secret, false),
		jsonInnerASCIINoEscape(secret, true),
		jsonInnerASCIIHTML(secret, false),
		jsonInnerASCIIHTML(secret, true),
		strconvQuoteInner(secret),
		url.QueryEscape(secret),
		url.PathEscape(secret),
	}
	seen := make(map[string]struct{}, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if _, dup := seen[c]; dup {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	return out
}

func sortedKnownSecrets() []string {
	mu.RLock()
	list := make([]string, 0, len(known))
	for s := range known {
		list = append(list, s)
	}
	mu.RUnlock()
	sort.Slice(list, func(i, j int) bool {
		if len(list[i]) != len(list[j]) {
			return len(list[i]) > len(list[j])
		}
		return list[i] < list[j]
	})
	return list
}

func redactText(value string, shortExact bool) string {
	// Scrub full remembered secrets BEFORE tokenPattern so secrets that contain
	// a bridge token prefix do not leave prefix/suffix fragments around [REDACTED].
	for _, secret := range sortedKnownSecrets() {
		runeLen := utf8.RuneCountInString(secret)
		for _, form := range secretEncodedForms(secret) {
			if runeLen >= 8 {
				value = strings.ReplaceAll(value, form, "[REDACTED]")
			} else if shortExact && value == form {
				value = "[REDACTED]"
			}
		}
	}
	value = tokenPattern.ReplaceAllString(value, "[REDACTED]")
	return value
}

// RedactString scrubs Bridge tokens and all remembered secrets from text.
func RedactString(value string) string {
	return redactText(value, true)
}

func resolveSafeKey(origKey string, origExists func(string) bool, resExists func(string) bool) string {
	safeKey := redactText(origKey, false)
	if safeKey != origKey {
		suffix := 1
		for origExists(safeKey) || resExists(safeKey) {
			safeKey = fmt.Sprintf("[REDACTED-%d]", suffix)
			suffix++
		}
	}
	return safeKey
}

// Redact recursively scrubs strings, pointers, structs, map keys (without colliding),
// map values, and slices/arrays without mutating the caller's containers.
func Redact(value any) any {
	return redactValue(value, nil)
}

func redactValue(value any, seen map[uintptr]struct{}) any {
	if value == nil {
		return nil
	}
	switch v := value.(type) {
	case string:
		return redactText(v, true)
	case *string:
		if v == nil {
			return (*string)(nil)
		}
		cleaned := redactText(*v, true)
		return &cleaned
	case json.Number:
		return v
	case map[string]any:
		if v == nil {
			return map[string]any(nil)
		}
		res := make(map[string]any, len(v))
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			safeKey := resolveSafeKey(k,
				func(candidate string) bool { _, ok := v[candidate]; return ok },
				func(candidate string) bool { _, ok := res[candidate]; return ok },
			)
			res[safeKey] = redactValue(v[k], seen)
		}
		return res
	case map[string]string:
		if v == nil {
			return map[string]string(nil)
		}
		res := make(map[string]string, len(v))
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			safeKey := resolveSafeKey(k,
				func(candidate string) bool { _, ok := v[candidate]; return ok },
				func(candidate string) bool { _, ok := res[candidate]; return ok },
			)
			res[safeKey] = redactText(v[k], true)
		}
		return res
	case []any:
		if v == nil {
			return []any(nil)
		}
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = redactValue(item, seen)
		}
		return out
	case []string:
		if v == nil {
			return []string(nil)
		}
		out := make([]string, len(v))
		for i, item := range v {
			out[i] = redactText(item, true)
		}
		return out
	case []map[string]any:
		if v == nil {
			return []map[string]any(nil)
		}
		out := make([]map[string]any, len(v))
		for i, item := range v {
			out[i] = redactValue(item, seen).(map[string]any)
		}
		return out
	default:
		rv := reflect.ValueOf(value)
		return redactReflect(rv, seen).Interface()
	}
}

func redactReflect(rv reflect.Value, seen map[uintptr]struct{}) reflect.Value {
	if !rv.IsValid() {
		return rv
	}
	if rv.Type() == jsonNumType {
		return rv
	}
	switch rv.Kind() {
	case reflect.String:
		cleaned := redactText(rv.String(), true)
		return reflect.ValueOf(cleaned).Convert(rv.Type())
	case reflect.Interface:
		if rv.IsNil() {
			return rv
		}
		inner := redactValue(rv.Elem().Interface(), seen)
		if inner == nil {
			return reflect.Zero(rv.Type())
		}
		iv := reflect.ValueOf(inner)
		if iv.Type().AssignableTo(rv.Type()) {
			return iv
		}
		return rv
	case reflect.Pointer:
		if rv.IsNil() {
			return rv
		}
		ptr := rv.Pointer()
		if seen == nil {
			seen = map[uintptr]struct{}{}
		}
		if _, cycle := seen[ptr]; cycle {
			return rv
		}
		seen[ptr] = struct{}{}
		defer delete(seen, ptr)
		elem := redactReflect(rv.Elem(), seen)
		out := reflect.New(rv.Type().Elem())
		out.Elem().Set(elem)
		return out
	case reflect.Slice:
		if rv.IsNil() {
			return rv
		}
		out := reflect.MakeSlice(rv.Type(), rv.Len(), rv.Len())
		for i := 0; i < rv.Len(); i++ {
			out.Index(i).Set(redactReflect(rv.Index(i), seen))
		}
		return out
	case reflect.Array:
		out := reflect.New(rv.Type()).Elem()
		for i := 0; i < rv.Len(); i++ {
			out.Index(i).Set(redactReflect(rv.Index(i), seen))
		}
		return out
	case reflect.Map:
		if rv.IsNil() {
			return rv
		}
		out := reflect.MakeMapWithSize(rv.Type(), rv.Len())
		keyType := rv.Type().Key()
		if keyType.Kind() == reflect.String {
			type kv struct {
				rawKey string
				rvKey  reflect.Value
			}
			keys := make([]kv, 0, rv.Len())
			for _, rk := range rv.MapKeys() {
				keys = append(keys, kv{rawKey: rk.String(), rvKey: rk})
			}
			sort.Slice(keys, func(i, j int) bool { return keys[i].rawKey < keys[j].rawKey })
			for _, item := range keys {
				safe := resolveSafeKey(item.rawKey,
					func(candidate string) bool {
						return rv.MapIndex(reflect.ValueOf(candidate).Convert(keyType)).IsValid()
					},
					func(candidate string) bool {
						return out.MapIndex(reflect.ValueOf(candidate).Convert(keyType)).IsValid()
					},
				)
				newKey := reflect.ValueOf(safe).Convert(keyType)
				out.SetMapIndex(newKey, redactReflect(rv.MapIndex(item.rvKey), seen))
			}
			return out
		}
		iter := rv.MapRange()
		for iter.Next() {
			out.SetMapIndex(redactReflect(iter.Key(), seen), redactReflect(iter.Value(), seen))
		}
		return out
	case reflect.Struct:
		out := reflect.New(rv.Type()).Elem()
		out.Set(rv)
		for i := 0; i < rv.NumField(); i++ {
			f := out.Field(i)
			if !f.CanSet() {
				continue
			}
			f.Set(redactReflect(rv.Field(i), seen))
		}
		return out
	default:
		return rv
	}
}

// RedactJSON marshals payload to JSON, unmarshals generic structure, recursively redacts it,
// and returns UTF-8 JSON bytes with a trailing newline (no HTML escaping).
func RedactJSON(payload any, indent bool) ([]byte, error) {
	raw, err := marshalNoEscape(payload, false)
	if err != nil {
		return nil, err
	}
	var generic any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	clean := Redact(generic)
	return marshalNoEscape(clean, indent)
}

// RedactMap deep-redacts a map via JSON normalization so nested structs, pointers,
// and custom JSON marshalers cannot leak remembered secrets or Bridge tokens.
func RedactMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	raw, err := RedactJSON(m, false)
	if err != nil {
		if cleaned, ok := Redact(m).(map[string]any); ok {
			return cleaned
		}
		return m
	}
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		if cleaned, ok := Redact(m).(map[string]any); ok {
			return cleaned
		}
		return m
	}
	return out
}

func marshalNoEscape(v any, indent bool) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if indent {
		enc.SetIndent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func getRaw(name string, authoritative, remember bool) (string, bool) {
	b := CurrentBackend()
	val, err := b.Get(Service, name)
	if err == nil && val != "" {
		if remember {
			Remember(val)
		}
		mu.Lock()
		memory[name] = val
		mu.Unlock()
		return val, true
	}
	if err == nil || errors.Is(err, ErrNotFound) {
		if authoritative {
			mu.Lock()
			delete(memory, name)
			mu.Unlock()
			return "", false
		}
	} else {
		warnOnce("backend", "No usable secure keyring; secrets stay in memory only and are unavailable to other processes/restarts. No plaintext fallback is written.")
		if authoritative {
			mu.Lock()
			delete(memory, name)
			mu.Unlock()
			return "", false
		}
	}
	mu.RLock()
	cached, ok := memory[name]
	mu.RUnlock()
	if !ok || cached == "" {
		return "", false
	}
	return cached, true
}

func setRaw(name, value string, remember bool) bool {
	if remember {
		Remember(value)
	}
	mu.Lock()
	memory[name] = value
	mu.Unlock()
	if err := CurrentBackend().Set(Service, name, value); err != nil {
		warnOnce("backend", "No usable secure keyring; secrets stay in memory only and are unavailable to other processes/restarts. No plaintext fallback is written.")
		return false
	}
	return true
}

// Get fetches a secret from the OS keyring (falling back to in-memory cache unless authoritative is true).
func Get(name string, authoritative bool) (string, bool) {
	return getRaw(name, authoritative, true)
}

// Set stores a secret in memory and attempts to persist it in the OS keyring.
// Returns true if persisted to the OS keyring, false if memory-only. Never writes plaintext files.
func Set(name, value string) bool {
	return setRaw(name, value, true)
}

// Delete removes a secret from memory and the OS keyring if present.
func Delete(name string) {
	mu.Lock()
	delete(memory, name)
	mu.Unlock()
	b := CurrentBackend()
	if _, err := b.Get(Service, name); err == nil {
		if derr := b.Delete(Service, name); derr != nil && !errors.Is(derr, ErrNotFound) {
			warnOnce("delete", "Keyring deletion unavailable; remove the entry in your OS keychain when it is unlocked.")
		}
	} else if !errors.Is(err, ErrNotFound) {
		warnOnce("delete", "Keyring deletion unavailable; remove the entry in your OS keychain when it is unlocked.")
	}
}

func HubKey(home string) string {
	return "hub:" + SHA256Hex(paths.ResolvePath(home))
}

func CallbackKey(home, taskID string) string {
	return "callback:" + SHA256Hex(paths.ResolvePath(home)) + ":" + taskID
}

func CallbackSecretKey(name string) (string, error) {
	if !cbNameRe.MatchString(name) {
		return "", errors.New("callback secret name must be 1-100 letters, digits, dots, underscores or hyphens")
	}
	return "callback-secret:" + name, nil
}

func LoadCallbackSecret(name *string) (*string, error) {
	if name == nil {
		return nil, nil
	}
	key, err := CallbackSecretKey(*name)
	if err != nil {
		return nil, err
	}
	val, ok := Get(key, true)
	if !ok {
		return nil, errors.New("callback_secret_name not found in keyring")
	}
	if utf8.RuneCountInString(val) < 32 {
		return nil, errors.New("callback signing secret must contain at least 32 characters")
	}
	return &val, nil
}

func callbackSecretNamesLocked() []string {
	raw, ok := getRaw("callback-secret-names", false, false)
	if !ok || raw == "" {
		return []string{}
	}
	var names []string
	if err := json.Unmarshal([]byte(raw), &names); err != nil {
		return []string{}
	}
	if names == nil {
		return []string{}
	}
	return names
}

func CallbackSecretNames() []string {
	cbNamesMu.Lock()
	defer cbNamesMu.Unlock()
	return callbackSecretNamesLocked()
}

func StoreCallbackSecret(name, value string, ephemeral bool) (bool, error) {
	key, err := CallbackSecretKey(name)
	if err != nil {
		return false, err
	}
	if utf8.RuneCountInString(value) < 32 {
		return false, errors.New("callback signing secret must contain at least 32 characters")
	}
	stored := Set(key, value)
	if !ephemeral {
		cbNamesMu.Lock()
		set := map[string]struct{}{name: {}}
		for _, existing := range callbackSecretNamesLocked() {
			set[existing] = struct{}{}
		}
		list := make([]string, 0, len(set))
		for n := range set {
			list = append(list, n)
		}
		sort.Strings(list)
		encoded, _ := json.Marshal(list)
		setRaw("callback-secret-names", string(encoded), false)
		cbNamesMu.Unlock()
	}
	return stored, nil
}

func DeleteCallbackSecret(name string, ephemeral bool) error {
	key, err := CallbackSecretKey(name)
	if err != nil {
		return err
	}
	Delete(key)
	if !ephemeral {
		cbNamesMu.Lock()
		var kept []string
		for _, n := range callbackSecretNamesLocked() {
			if n != name {
				kept = append(kept, n)
			}
		}
		if kept == nil {
			kept = []string{}
		}
		encoded, _ := json.Marshal(kept)
		setRaw("callback-secret-names", string(encoded), false)
		cbNamesMu.Unlock()
	}
	return nil
}

// CloudKey returns the cloud provider API key from OS keyring first, or explicit env fallback.
func CloudKey(provider, envName string) (string, bool) {
	if val, ok := Get("cloud:"+provider, false); ok && val != "" {
		return val, true
	}
	if envName != "" {
		if val := os.Getenv(envName); val != "" {
			warnOnce("env:"+envName, fmt.Sprintf("Cloud credential uses explicit environment fallback %s; prefer agent-bridge secrets set %s.", envName, provider))
			return Remember(val), true
		}
	}
	return "", false
}

// MigrateReport summarizes legacy plaintext artifact cleanup in a bridge home.
type MigrateReport struct {
	RemovedLegacyHubJSON    bool     `json:"removed_legacy_hub_json"`
	MigratedCallbackSecrets []string `json:"migrated_callback_secrets"`
	ScrubbedFiles           []string `json:"scrubbed_files"`
	Warnings                []string `json:"warnings"`
}

// Migrate removes legacy plaintext tokens from hub.json, moves callback-secrets/*
// into the secure keyring, and scrubs any remembered/pattern secrets from bridge files.
func Migrate(home string) MigrateReport {
	report := MigrateReport{
		MigratedCallbackSecrets: []string{},
		ScrubbedFiles:           []string{},
		Warnings:                []string{},
	}
	home = paths.ResolvePath(home)
	discovery := filepath.Join(home, "hub.json")
	if raw, err := os.ReadFile(discovery); err == nil {
		var info map[string]any
		if jerr := json.Unmarshal(raw, &info); jerr == nil {
			if tok, ok := info["token"].(string); ok && tok != "" {
				Remember(tok)
				if rerr := os.Remove(discovery); rerr != nil {
					report.Warnings = append(report.Warnings, fmt.Sprintf("could not remove legacy hub.json: %v", rerr))
				} else {
					report.RemovedLegacyHubJSON = true
				}
			}
		} else {
			if rerr := os.Remove(discovery); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				report.Warnings = append(report.Warnings, fmt.Sprintf("could not remove unreadable hub.json: %v", rerr))
			} else {
				report.RemovedLegacyHubJSON = true
			}
		}
	}

	cbDir := filepath.Join(home, "callback-secrets")
	if entries, err := os.ReadDir(cbDir); err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			p := filepath.Join(cbDir, entry.Name())
			raw, rerr := os.ReadFile(p)
			if rerr != nil || !utf8.Valid(raw) {
				report.Warnings = append(report.Warnings, fmt.Sprintf("could not migrate legacy callback secret %s", entry.Name()))
				continue
			}
			if !Set(CallbackKey(home, entry.Name()), string(raw)) {
				report.Warnings = append(report.Warnings, fmt.Sprintf("keyring unavailable; kept legacy callback secret %s on disk", entry.Name()))
				continue
			}
			if uerr := os.Remove(p); uerr != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("could not remove legacy callback secret %s: %v", entry.Name(), uerr))
				continue
			}
			report.MigratedCallbackSecrets = append(report.MigratedCallbackSecrets, entry.Name())
		}
		if rerr := os.Remove(cbDir); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			report.Warnings = append(report.Warnings, fmt.Sprintf("could not remove legacy callback-secrets dir: %v", rerr))
		}
	}

	lockedTargets := map[string]bool{
		filepath.Join(home, "state.json"): true,
		filepath.Join(home, "pids.json"):  true,
	}
	var targets []string
	targets = append(targets, filepath.Join(home, "state.json"), filepath.Join(home, "pids.json"))
	for _, sub := range []string{"transcripts", "results", "logs"} {
		dir := filepath.Join(home, sub)
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() {
				targets = append(targets, filepath.Join(dir, e.Name()))
			}
		}
	}
	scrubTarget := func(p string) {
		raw, err := os.ReadFile(p)
		if err != nil {
			return
		}
		if !utf8.Valid(raw) {
			report.Warnings = append(report.Warnings, fmt.Sprintf("skipped non-UTF-8 file %s", filepath.Base(p)))
			return
		}
		if filepath.Ext(p) == ".json" {
			var payload any
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.UseNumber()
			if err := dec.Decode(&payload); err != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("skipped invalid JSON %s", filepath.Base(p)))
				return
			}
			cleaned := Redact(payload)
			origNorm, _ := marshalNoEscape(payload, false)
			cleanNorm, _ := marshalNoEscape(cleaned, false)
			if !bytes.Equal(origNorm, cleanNorm) {
				out, err := marshalNoEscape(cleaned, true)
				if err == nil && writeFileAtomicRaw(p, out) == nil {
					report.ScrubbedFiles = append(report.ScrubbedFiles, p)
				}
			}
			return
		}
		orig := string(raw)
		cleaned := RedactString(orig)
		if cleaned != orig {
			if writeFileAtomicRaw(p, []byte(cleaned)) == nil {
				report.ScrubbedFiles = append(report.ScrubbedFiles, p)
			}
		}
	}
	for _, p := range targets {
		if lockedTargets[p] {
			if lerr := withOptionalFileLock(p+".lock", func() error {
				scrubTarget(p)
				return nil
			}); lerr != nil {
				report.Warnings = append(report.Warnings, fmt.Sprintf("could not lock %s for scrubbing: %v", filepath.Base(p), lerr))
			}
			continue
		}
		scrubTarget(p)
	}
	return report
}

func writeFileAtomicRaw(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// DecodeWinVaultLegacyBlob decodes a known legacy Python jaraco/keyring WinVaultKeyring
// credential blob. WinVaultKeyring writes UTF-16LE bytes (without BOM), so strict
// UTF-16LE is preferred unconditionally for even-length blobs before falling back to UTF-8.
func DecodeWinVaultLegacyBlob(blob []byte) (string, error) {
	if len(blob) == 0 {
		return "", nil
	}
	if len(blob) >= 2 && blob[0] == 0xFF && blob[1] == 0xFE {
		return decodeUTF16LEStrict(blob[2:])
	}
	if len(blob)%2 == 0 {
		if s, err := decodeUTF16LEStrict(blob); err == nil {
			return s, nil
		}
	}
	if utf8.Valid(blob) {
		return strings.TrimRight(string(blob), "\x00"), nil
	}
	return "", errors.New("legacy credential blob is neither valid UTF-16LE nor UTF-8")
}

// DecodeWinVaultBlob decodes a generic Windows Credential Manager blob that may be
// either UTF-16LE (Python jaraco/keyring) or UTF-8.
func DecodeWinVaultBlob(blob []byte) (string, error) {
	if len(blob) == 0 {
		return "", nil
	}
	// UTF-16LE BOM check
	if len(blob) >= 2 && blob[0] == 0xFF && blob[1] == 0xFE {
		return decodeUTF16LEStrict(blob[2:])
	}
	if len(blob)%2 == 0 {
		if s, err := decodeUTF16LEStrict(blob); err == nil {
			// Guard against accidental pure-ASCII UTF-8 bytes decoded as CJK mojibake:
			// in UTF-16LE ASCII every odd byte is 0x00, whereas UTF-8 ASCII has no 0x00 bytes.
			if looksLikeUTF16LE(blob) || !utf8.Valid(blob) {
				return s, nil
			}
		}
	}
	if utf8.Valid(blob) {
		return strings.TrimRight(string(blob), "\x00"), nil
	}
	if len(blob)%2 == 0 {
		if s, err := decodeUTF16LEStrict(blob); err == nil {
			return s, nil
		}
	}
	return "", errors.New("credential blob is neither valid UTF-16LE nor UTF-8")
}

// EncodeUTF16LE encodes s as little-endian UTF-16 bytes (for Windows keyring compat tests).
func EncodeUTF16LE(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, len(u16)*2)
	for i, code := range u16 {
		binary.LittleEndian.PutUint16(out[i*2:], code)
	}
	return out
}

func looksLikeUTF16LE(blob []byte) bool {
	if len(blob) == 0 || len(blob)%2 != 0 {
		return false
	}
	zerosOnOdd := 0
	zerosOnEven := 0
	pairs := len(blob) / 2
	for i := 0; i < len(blob); i += 2 {
		if blob[i] == 0 {
			zerosOnEven++
		}
		if blob[i+1] == 0 {
			zerosOnOdd++
		}
	}
	if zerosOnOdd > 0 && zerosOnOdd >= zerosOnEven {
		return true
	}
	// Non-ASCII UTF-16LE (e.g. all CJK characters): check if blob fails UTF-8 decoding.
	return !utf8.Valid(blob) && pairs > 0
}

func decodeUTF16LEStrict(blob []byte) (string, error) {
	if len(blob)%2 != 0 {
		return "", errors.New("odd byte length for UTF-16LE")
	}
	u16 := make([]uint16, len(blob)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(blob[i*2:])
	}
	// Strip trailing NUL code units.
	for len(u16) > 0 && u16[len(u16)-1] == 0 {
		u16 = u16[:len(u16)-1]
	}
	// Reject unpaired surrogates.
	for i := 0; i < len(u16); i++ {
		c := u16[i]
		if c >= 0xD800 && c <= 0xDBFF {
			if i+1 >= len(u16) || u16[i+1] < 0xDC00 || u16[i+1] > 0xDFFF {
				return "", errors.New("unpaired high surrogate")
			}
			i++
		} else if c >= 0xDC00 && c <= 0xDFFF {
			return "", errors.New("unpaired low surrogate")
		}
	}
	return string(utf16.Decode(u16)), nil
}

// MemoryBackend is an in-memory Backend intended for tests.
type MemoryBackend struct {
	mu      sync.RWMutex
	Values  map[string]string
	Legacy  map[string][]byte // simulates WinVaultKeyring raw UTF-16LE blobs keyed by name+"@"+service
	FailAll bool
}

func NewMemoryBackend() *MemoryBackend {
	return &MemoryBackend{
		Values: map[string]string{},
		Legacy: map[string][]byte{},
	}
}

func (m *MemoryBackend) Get(service, name string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.FailAll {
		return "", ErrUnavailable
	}
	if v, ok := m.Values[service+"\x00"+name]; ok {
		return v, nil
	}
	if blob, ok := m.Legacy[name+"@"+service]; ok {
		return DecodeWinVaultLegacyBlob(blob)
	}
	return "", ErrNotFound
}

func (m *MemoryBackend) Set(service, name, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.FailAll {
		return ErrUnavailable
	}
	m.Values[service+"\x00"+name] = value
	return nil
}

func (m *MemoryBackend) Delete(service, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.FailAll {
		return ErrUnavailable
	}
	delete(m.Values, service+"\x00"+name)
	delete(m.Legacy, name+"@"+service)
	return nil
}

func (m *MemoryBackend) MigrateLegacy(service string, names []string, cleanLegacy bool) ([]string, []string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.FailAll {
		return nil, nil, ErrUnavailable
	}
	var migrated, skipped []string
	for _, name := range names {
		k := service + "\x00" + name
		if _, exists := m.Values[k]; exists {
			skipped = append(skipped, name)
			continue
		}
		lk := name + "@" + service
		blob, ok := m.Legacy[lk]
		if !ok {
			continue
		}
		val, err := DecodeWinVaultLegacyBlob(blob)
		if err != nil {
			skipped = append(skipped, name)
			continue
		}
		m.Values[k] = val
		if cleanLegacy {
			delete(m.Legacy, lk)
		}
		migrated = append(migrated, name)
	}
	return migrated, skipped, nil
}
