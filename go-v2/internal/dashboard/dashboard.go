package dashboard

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	embedassets "github.com/Fei-Craft/Agent-Bridge/go-v2/embed"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/config"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/paths"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/registry"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/remote"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
)

const CookieName = "agent_bridge_ui"

var CookieTools = map[string]bool{
	"list_agents":      true,
	"list_sessions":    true,
	"check_task":       true,
	"get_result":       true,
	"get_transcript":   true,
	"dispatch_task":    true,
	"invoke":           true,
	"cancel_task":      true,
	"list_approvals":   true,
	"approve_approval": true,
	"deny_approval":    true,
	"dashboard_data":   true,
}

var SecurityHeaders = map[string]string{
	"Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
	"X-Frame-Options":         "DENY",
	"X-Content-Type-Options":  "nosniff",
	"Cache-Control":           "no-store",
	"Referrer-Policy":         "no-referrer",
}

// ApplyHeaders wraps an http.Handler with strict CSP and anti-clickjacking headers.
func ApplyHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range SecurityHeaders {
			w.Header().Set(k, v)
		}
		next.ServeHTTP(w, r)
	})
}

type uiSession struct {
	expires time.Time
	csrf    string
}

type Dashboard struct {
	registry *registry.Registry
	gateway  *remote.Gateway
	origin   string
	netloc   string
	scheme   string
	enabled  bool
	uiFS     fs.FS

	mu       sync.Mutex
	codes    map[string]time.Time
	sessions map[string]uiSession
}

func New(reg *registry.Registry, gw *remote.Gateway, originURL string) *Dashboard {
	origin := strings.TrimRight(originURL, "/")
	u, _ := url.Parse(origin)
	host := ""
	netloc := ""
	scheme := "http"
	if u != nil {
		host = u.Hostname()
		netloc = u.Host
		scheme = u.Scheme
	}
	return &Dashboard{
		registry: reg,
		gateway:  gw,
		origin:   origin,
		netloc:   netloc,
		scheme:   scheme,
		enabled:  config.IsLoopbackHost(host),
		uiFS:     embedassets.UI(),
		codes:    map[string]time.Time{},
		sessions: map[string]uiSession{},
	}
}

func remoteHost(r *http.Request) string {
	if r.RemoteAddr == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

func (d *Dashboard) Local(r *http.Request) bool {
	if !d.enabled {
		return false
	}
	if r.Host != d.netloc {
		return false
	}
	if !config.IsLoopbackHost(remoteHost(r)) {
		return false
	}
	if orig := r.Header.Get("Origin"); orig != "" && orig != d.origin {
		return false
	}
	// L5: strict allowlist for Sec-Fetch-Site.
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	return true
}

func (d *Dashboard) pruneLocked() {
	now := time.Now()
	for k, exp := range d.codes {
		if !exp.After(now) {
			delete(d.codes, k)
		}
	}
	for k, sess := range d.sessions {
		if !sess.expires.After(now) {
			delete(d.sessions, k)
		}
	}
}

func (d *Dashboard) Issue(r *http.Request) (map[string]any, error) {
	if !d.Local(r) {
		return nil, errors.New("UI is available only on the admin loopback origin")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pruneLocked()
	if len(d.codes) >= 128 {
		return nil, errors.New("too many pending UI logins")
	}
	code, err := secrets.GenerateToken("abu_")
	if err != nil {
		return nil, err
	}
	d.codes[secrets.SHA256Hex(code)] = time.Now().Add(60 * time.Second)
	return map[string]any{
		"ok":         true,
		"url":        d.origin + "/ui#code=" + code,
		"expires_in": 60,
	}, nil
}

func (d *Dashboard) Authorized(r *http.Request, tool string) bool {
	if !CookieTools[tool] || !d.Local(r) {
		return false
	}
	hdr := r.Header.Get("X-Agent-Bridge-UI")
	if hdr == "" {
		return false
	}
	c, err := r.Cookie(CookieName)
	if err != nil || c.Value == "" {
		return false
	}
	digest := secrets.SHA256Hex(c.Value)
	d.mu.Lock()
	d.pruneLocked()
	sess, ok := d.sessions[digest]
	d.mu.Unlock()
	if !ok {
		return false
	}
	// M7: require per-session random CSRF token in X-Agent-Bridge-UI to prevent
	// sibling localhost origins from reusing the port-agnostic Path=/ cookie.
	return subtle.ConstantTimeCompare([]byte(hdr), []byte(sess.csrf)) == 1
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	data, err := secrets.RedactJSON(payload, false)
	if err != nil {
		_, _ = w.Write([]byte(`{"ok":false,"error":"encoding error"}`))
		return
	}
	_, _ = w.Write(bytes.TrimSuffix(data, []byte("\n")))
}

// ServeHTTP serves /ui, /ui/, /ui/app.js, /ui/style.css, /ui/login, /ui/logout, /ui/data.
func (d *Dashboard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !d.Local(r) {
		status := http.StatusNotFound
		if d.enabled {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]any{"ok": false, "error": "local origin required"})
		return
	}
	switch {
	case r.URL.Path == "/ui/login" && r.Method == http.MethodPost:
		if r.Header.Get("X-Agent-Bridge-UI") != "1" {
			writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "UI header required"})
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 2049))
		if err != nil || len(raw) > 2048 {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false})
			return
		}
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid login code"})
			return
		}
		code, ok := body["code"].(string)
		if !ok || code == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid login code"})
			return
		}
		digest := secrets.SHA256Hex(code)
		d.mu.Lock()
		d.pruneLocked()
		exp, exists := d.codes[digest]
		delete(d.codes, digest)
		if !exists || !exp.After(time.Now()) || len(d.sessions) >= 128 {
			d.mu.Unlock()
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "login code expired or used"})
			return
		}
		cookieVal, cerr := secrets.GenerateToken("abs_")
		if cerr != nil {
			d.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "failed to issue session"})
			return
		}
		csrfToken, csErr := secrets.GenerateToken("")
		if csErr != nil {
			d.mu.Unlock()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "failed to issue session"})
			return
		}
		d.sessions[secrets.SHA256Hex(cookieVal)] = uiSession{
			expires: time.Now().Add(time.Hour),
			csrf:    csrfToken,
		}
		d.mu.Unlock()
		http.SetCookie(w, &http.Cookie{
			Name:     CookieName,
			Value:    cookieVal,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			Secure:   d.scheme == "https",
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "csrf_token": csrfToken})
	case r.URL.Path == "/ui/logout" && r.Method == http.MethodPost:
		if !d.Authorized(r, "dashboard_data") {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "UI login required"})
			return
		}
		if c, err := r.Cookie(CookieName); err == nil {
			d.mu.Lock()
			delete(d.sessions, secrets.SHA256Hex(c.Value))
			d.mu.Unlock()
		}
		http.SetCookie(w, &http.Cookie{
			Name:     CookieName,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			Secure:   d.scheme == "https",
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case r.URL.Path == "/ui/data" && r.Method == http.MethodGet:
		if !d.Authorized(r, "dashboard_data") {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "UI login required"})
			return
		}
		rc := d.registry.Config.Hub.Remote
		wsMap := map[string]any{}
		for name, p := range rc.RemoteWorkspaces {
			expanded := paths.ExpandUser(p)
			abs, aerr := filepath.Abs(expanded)
			if aerr != nil {
				wsMap[name] = nil
				continue
			}
			real, rerr := filepath.EvalSymlinks(abs)
			if rerr != nil {
				wsMap[name] = nil
				continue
			}
			st, serr := os.Stat(real)
			if serr != nil || !st.IsDir() {
				wsMap[name] = nil
				continue
			}
			wsMap[name] = real
		}
		auditEntries := readAuditTail(paths.RemoteAuditPath(d.registry.Home()))
		tasks := d.registry.SnapshotTasks()
		sort.Slice(tasks, func(i, j int) bool {
			return tasks[i].CreatedAt > tasks[j].CreatedAt
		})
		if len(tasks) > 500 {
			tasks = tasks[:500]
		}
		taskRows := make([]map[string]any, 0, len(tasks))
		for _, t := range tasks {
			taskRows = append(taskRows, map[string]any{
				"task_id":           t.TaskID,
				"session_id":        t.SessionID,
				"agent":             t.Agent,
				"status":            string(t.Status),
				"message":           t.Message,
				"created_at":        t.CreatedAt,
				"caller_delivery":   t.CallerDelivery,
				"callback_delivery": t.CallbackDelivery,
			})
		}
		var approvals any = []any{}
		publicURL := ""
		if d.gateway != nil {
			approvals = d.gateway.ListApprovals()["approvals"]
			publicURL = d.gateway.PublicURL()
		}
		agents := rc.RemoteCallableAgents
		if agents == nil {
			agents = []string{}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    true,
			"tasks": taskRows,
			"remote": map[string]any{
				"enabled":          rc.Enabled,
				"public_url":       publicURL,
				"agents":           agents,
				"workspaces":       wsMap,
				"require_approval": rc.RequireApproval,
			},
			"audit":     auditEntries,
			"approvals": approvals,
		})
	case r.Method == http.MethodGet && (r.URL.Path == "/ui" || r.URL.Path == "/ui/" || r.URL.Path == "/ui/app.js" || r.URL.Path == "/ui/style.css"):
		var name, media string
		switch r.URL.Path {
		case "/ui", "/ui/":
			name, media = "index.html", "text/html; charset=utf-8"
		case "/ui/app.js":
			name, media = "app.js", "application/javascript; charset=utf-8"
		case "/ui/style.css":
			name, media = "style.css", "text/css; charset=utf-8"
		}
		data, err := fs.ReadFile(d.uiFS, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", media)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	default:
		http.NotFound(w, r)
	}
}

func readAuditTail(p string) []any {
	st, err := os.Stat(p)
	if err != nil || st.IsDir() {
		return []any{}
	}
	f, err := os.Open(p)
	if err != nil {
		return []any{}
	}
	defer func() { _ = f.Close() }()
	const maxRead int64 = 65536
	start := st.Size() - maxRead
	if start < 0 {
		start = 0
	}
	_, _ = f.Seek(start, io.SeekStart)
	blob, err := io.ReadAll(io.LimitReader(f, maxRead))
	if err != nil {
		return []any{}
	}
	lines := bytes.Split(blob, []byte("\n"))
	var parsed []any
	for _, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var obj map[string]any
		if json.Unmarshal(trimmed, &obj) == nil {
			parsed = append(parsed, obj)
		}
	}
	if len(parsed) > 30 {
		parsed = parsed[len(parsed)-30:]
	}
	if parsed == nil {
		return []any{}
	}
	return parsed
}
