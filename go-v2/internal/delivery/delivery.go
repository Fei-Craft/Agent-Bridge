package delivery

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/model"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/secrets"
	"github.com/Fei-Craft/Agent-Bridge/go-v2/internal/workenv"
)

const (
	CallbackAttempts = 4
	RetryBase        = 1 * time.Second
)

// Special-purpose non-global IPv4 prefixes (matching Python ipaddress.is_global == False).
var nonGlobalIPv4Prefixes = mustParsePrefixes(
	"0.0.0.0/8",       // RFC 1122 "this network"
	"10.0.0.0/8",      // RFC 1918 private
	"100.64.0.0/10",   // RFC 6598 shared address space (CGNAT)
	"127.0.0.0/8",     // RFC 1122 loopback
	"169.254.0.0/16",  // RFC 3927 link-local (incl. cloud metadata 169.254.169.254)
	"172.16.0.0/12",   // RFC 1918 private
	"192.0.0.0/24",    // RFC 6890 IETF protocol assignments
	"192.0.2.0/24",    // RFC 5737 TEST-NET-1
	"192.88.99.0/24",  // RFC 7526 deprecated 6to4 relay anycast
	"192.168.0.0/16",  // RFC 1918 private
	"198.18.0.0/15",   // RFC 2544 benchmarking
	"198.51.100.0/24", // RFC 5737 TEST-NET-2
	"203.0.113.0/24",  // RFC 5737 TEST-NET-3
	"224.0.0.0/4",     // multicast
	"240.0.0.0/4",     // reserved / broadcast
)

// IPv6 uses a strict global unicast allowlist (2000::/3) minus special-purpose sub-ranges.
// This automatically rejects ::/96, ::ffff:0:0:0/96, 64:ff9b::/96, 100::/64, 5f00::/16,
// fc00::/7, fe80::/10, fec0::/10, ff00::/8, and all reserved space outside 2000::/3.
var (
	globalIPv6Prefix          = netip.MustParsePrefix("2000::/3")
	nonGlobalIPv6In2000Prefix = mustParsePrefixes(
		"2001::/32",    // RFC 4380 Teredo tunneling
		"2001:2::/48",  // RFC 5180 benchmarking
		"2001:10::/28", // RFC 4843 deprecated ORCHID
		"2001:20::/28", // RFC 7343 ORCHIDv2
		"2001:db8::/32", // RFC 3849 documentation
		"2002::/16",    // RFC 3056 6to4
		"3fff::/20",    // RFC 9637 documentation
	)
)

const (
	maxPinnedAddrs        = 16
	callbackAttemptBudget = 15 * time.Second
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// IsPublicAddr reports whether addr is strictly globally routable (unmapping IPv4-in-IPv6).
func IsPublicAddr(addr netip.Addr) bool {
	if addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return false
	}
	if addr.Is4() {
		for _, p := range nonGlobalIPv4Prefixes {
			if p.Contains(addr) {
				return false
			}
		}
		return true
	}
	if addr.Is6() {
		if !globalIPv6Prefix.Contains(addr) {
			return false
		}
		for _, p := range nonGlobalIPv6In2000Prefix {
			if p.Contains(addr) {
				return false
			}
		}
		return true
	}
	return false
}

// ResolverFunc can be overridden in tests to inject deterministic DNS results.
type ResolverFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// DefaultResolver resolves IP addresses via net.DefaultResolver.
func DefaultResolver(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	return ips, nil
}

// Destination describes a validated, IP-pinned callback target with original Host authority and TLS SNI hostname.
type Destination struct {
	Addrs     []netip.Addr
	Port      string
	Authority string
	Hostname  string
	ParsedURL *url.URL
}

// ValidateCallback checks callback_url and optional signing secret against SSRF rules.
func ValidateCallback(ctx context.Context, rawURL *string, secret *string, allowInsecure bool, resolver ResolverFunc) error {
	if secret != nil && (rawURL == nil || *rawURL == "") {
		return errors.New("callback_secret requires callback_url")
	}
	if secret != nil && len([]rune(*secret)) < 32 {
		return errors.New("callback_secret must contain at least 32 characters")
	}
	if rawURL != nil && *rawURL != "" {
		_, err := ResolveDestinations(ctx, *rawURL, allowInsecure, resolver)
		return err
	}
	return nil
}

// ResolveDestinations parses rawURL, resolves DNS once, rejects any non-public IP
// (unless allowInsecure && loopback), and returns deduplicated pinned IP addresses.
func ResolveDestinations(ctx context.Context, rawURL string, allowInsecure bool, resolver ResolverFunc) (*Destination, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("callback_url must be HTTPS, without credentials or fragment")
	}
	if u.Scheme == "http" && !allowInsecure {
		return nil, errors.New("callback_url must use HTTPS; loopback HTTP requires hub.allow_insecure_callbacks")
	}
	hostname := u.Hostname()
	if strings.Contains(hostname, "%") {
		return nil, errors.New("callback_url must resolve only to public addresses (or explicitly allowed loopback)")
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	} else {
		portNum, perr := strconv.Atoi(port)
		if perr != nil || portNum < 1 || portNum > 65535 {
			return nil, errors.New("callback_url port must be between 1 and 65535")
		}
	}
	var addrs []netip.Addr
	if lit, perr := netip.ParseAddr(hostname); perr == nil {
		addrs = []netip.Addr{lit}
	} else {
		if resolver == nil {
			resolver = DefaultResolver
		}
		rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		addrs, err = resolver(rctx, hostname)
		if err != nil {
			return nil, errors.New("callback_url hostname could not be resolved")
		}
	}
	if len(addrs) == 0 {
		return nil, errors.New("callback_url hostname has no addresses")
	}
	seen := map[netip.Addr]bool{}
	pinned := make([]netip.Addr, 0, min(len(addrs), maxPinnedAddrs))
	for _, rawAddr := range addrs {
		if rawAddr.Zone() != "" {
			return nil, errors.New("callback_url must resolve only to public addresses (or explicitly allowed loopback)")
		}
		addr := rawAddr.Unmap()
		loopbackAllowed := allowInsecure && addr.IsLoopback()
		if !loopbackAllowed && (u.Scheme == "http" || !IsPublicAddr(addr)) {
			return nil, errors.New("callback_url must resolve only to public addresses (or explicitly allowed loopback)")
		}
		if !seen[addr] {
			seen[addr] = true
			if len(pinned) < maxPinnedAddrs {
				pinned = append(pinned, addr)
			}
		}
	}
	return &Destination{
		Addrs:     pinned,
		Port:      port,
		Authority: u.Host,
		Hostname:  hostname,
		ParsedURL: u,
	}, nil
}

// ComputeSignature computes the HMAC-SHA256 hex digest over "<timestamp>.<taskID>.<body>".
func ComputeSignature(secret, timestamp, taskID string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write([]byte(taskID))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// Pending reports whether task still has an undelivered caller notification or callback.
func Pending(task *model.Task) bool {
	if task == nil {
		return false
	}
	if task.NotifyCaller {
		if st, _ := task.CallerDelivery["status"].(string); st == "pending" {
			return true
		}
	}
	if model.Deref(task.CallbackURL) != "" {
		st, _ := task.CallbackDelivery["status"].(string)
		if st == "pending" || st == "sending" {
			return true
		}
	}
	return false
}

// Host abstracts the Registry methods needed by Deliveries without cyclic imports.
type Host interface {
	Home() string
	AllowInsecureCallbacks() bool
	SnapshotTasks() []*model.Task
	IsTaskDone(taskID string) bool
	GetSession(sessionID string) *model.Session
	SessionBusy(sessionID string) bool
	GetResultPayload(ctx context.Context, taskID string) (map[string]any, error)
	DispatchNotification(ctx context.Context, session *model.Session, message, sourceTaskID string) (string, error)
	UpdateCallerDelivery(taskID string, status map[string]any)
	UpdateCallbackDelivery(taskID string, mutate func(m map[string]any))
	Save()
	FlushState(ctx context.Context) bool
}

// Engine is an event-driven delivery worker handling notify_caller and IP+SNI pinned HMAC callbacks.
type Engine struct {
	host     Host
	resolver ResolverFunc
	tlsCfg   *tls.Config // optional override for HTTPS tests with self-signed certs
	baseWait time.Duration

	mu            sync.Mutex
	workerContext map[string]string
	inFlight      map[string]bool
	started       bool
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	wakeCh        chan struct{}
}

func NewEngine(host Host) *Engine {
	return &Engine{
		host:          host,
		resolver:      DefaultResolver,
		baseWait:      RetryBase,
		workerContext: map[string]string{},
		inFlight:      map[string]bool{},
		wakeCh:        make(chan struct{}, 1),
	}
}

func (e *Engine) SetResolver(r ResolverFunc) {
	e.mu.Lock()
	e.resolver = r
	e.mu.Unlock()
}

func (e *Engine) SetTLSConfig(cfg *tls.Config) {
	e.mu.Lock()
	e.tlsCfg = cfg
	e.mu.Unlock()
}

func (e *Engine) SetRetryBase(d time.Duration) {
	e.mu.Lock()
	e.baseWait = d
	e.mu.Unlock()
}

func (e *Engine) SetWorkerContext(m map[string]string) {
	e.mu.Lock()
	cp := make(map[string]string, len(m))
	for k, v := range m {
		cp[k] = v
	}
	e.workerContext = cp
	e.mu.Unlock()
}

func (e *Engine) StoreSecret(taskID, secret string) {
	secrets.Set(secrets.CallbackKey(e.host.Home(), taskID), secret)
}

func (e *Engine) DeleteSecret(taskID string) {
	secrets.Delete(secrets.CallbackKey(e.host.Home(), taskID))
}

// Wake notifies the event-driven delivery goroutine immediately (non-blocking).
func (e *Engine) Wake() {
	select {
	case e.wakeCh <- struct{}{}:
	default:
	}
}

func (e *Engine) Start() {
	e.mu.Lock()
	if e.started {
		e.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	e.started = true
	e.wg.Add(1)
	e.mu.Unlock()

	go e.loop(ctx)
	e.Wake()
}

func (e *Engine) Stop() {
	e.mu.Lock()
	if !e.started {
		e.mu.Unlock()
		return
	}
	cancel := e.cancel
	e.started = false
	e.cancel = nil
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	e.wg.Wait()
}

func (e *Engine) loop(ctx context.Context) {
	defer e.wg.Done()
	timer := time.NewTimer(time.Hour)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	defer timer.Stop()

	for {
		nextDelay := e.Tick(ctx)
		if nextDelay > 0 {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(nextDelay)
			select {
			case <-ctx.Done():
				return
			case <-e.wakeCh:
			case <-timer.C:
			}
		} else {
			select {
			case <-ctx.Done():
				return
			case <-e.wakeCh:
			}
		}
	}
}

// Tick performs a single sweep across terminal tasks and returns the earliest future retry delay (or 0 if idle).
func (e *Engine) Tick(ctx context.Context) time.Duration {
	tasks := e.host.SnapshotTasks()
	sort.Slice(tasks, func(i, j int) bool {
		if tasks[i].CreatedAt != tasks[j].CreatedAt {
			return tasks[i].CreatedAt < tasks[j].CreatedAt
		}
		return tasks[i].TaskID < tasks[j].TaskID
	})
	blocked := map[string]bool{}
	var minWait time.Duration
	updateMin := func(d time.Duration) {
		if d <= 0 {
			d = 20 * time.Millisecond
		}
		if minWait == 0 || d < minWait {
			minWait = d
		}
	}

	nowSec := float64(time.Now().UnixNano()) / 1e9
	for _, task := range tasks {
		if !task.Status.IsTerminal() || !e.host.IsTaskDone(task.TaskID) {
			if task.NotifyCaller && model.Deref(task.CallerSessionID) != "" {
				blocked[*task.CallerSessionID] = true
			}
			continue
		}
		if task.NotifyCaller {
			if st, _ := task.CallerDelivery["status"].(string); st == "pending" {
				caller := model.Deref(task.CallerSessionID)
				if caller != "" && !blocked[caller] {
					blocked[caller] = true
					if !e.Notify(ctx, task) {
						// Caller session currently busy; will also wake when that turn finishes.
						updateMin(250 * time.Millisecond)
					}
				}
			}
		}
		if model.Deref(task.CallbackURL) != "" {
			st, _ := task.CallbackDelivery["status"].(string)
			if st == "pending" || st == "sending" {
				retryAt := toFloat(task.CallbackDelivery["retry_at"])
				e.mu.Lock()
				running := e.inFlight[task.TaskID]
				if !running && nowSec >= retryAt {
					e.inFlight[task.TaskID] = true
					e.wg.Add(1)
					tid := task.TaskID
					tCopy := task.Clone()
					go func() {
						defer e.wg.Done()
						defer func() {
							e.mu.Lock()
							delete(e.inFlight, tid)
							e.mu.Unlock()
							e.Wake()
						}()
						e.DeliverCallback(ctx, tCopy)
					}()
				} else if !running && retryAt > nowSec {
					updateMin(time.Duration((retryAt - nowSec) * float64(time.Second)))
				}
				e.mu.Unlock()
			}
		}
	}
	return minWait
}

// Notify delivers a terminal task result back into its caller session when idle.
// Returns true if finalized (delivered or failed), false if deferred because the caller is busy.
func (e *Engine) Notify(ctx context.Context, task *model.Task) bool {
	callerID := model.Deref(task.CallerSessionID)
	session := e.host.GetSession(callerID)
	if session == nil || session.ProcState == model.ProcDead || session.Remote["resumable"] == false {
		e.host.UpdateCallerDelivery(task.TaskID, map[string]any{
			"status": "failed",
			"error":  "caller session unavailable",
		})
		e.host.Save()
		return true
	}
	if existing, ok := session.NotificationReceipts[task.TaskID]; ok {
		e.host.UpdateCallerDelivery(task.TaskID, map[string]any{
			"status":  "delivered",
			"task_id": existing,
		})
		e.host.Save()
		return true
	}
	if e.host.SessionBusy(session.SessionID) {
		return false
	}
	result, err := e.host.GetResultPayload(ctx, task.TaskID)
	if err != nil {
		return false
	}
	files, _ := result["files_changed"].([]string)
	if len(files) > 20 {
		files = files[:20]
	}
	remoteSummary := map[string]any{}
	for _, k := range []string{"url", "pr_urls"} {
		if v, ok := task.Remote[k]; ok {
			remoteSummary[k] = v
		}
	}
	resText, _ := result["result_text"].(string)
	// Redact BEFORE truncating so partial tokens cannot survive truncation.
	resText = secrets.RedactString(resText)
	if r := []rune(resText); len(r) > 4000 {
		resText = string(r[:4000])
	}
	summary := map[string]any{
		"agent":         result["agent"],
		"task_id":       result["task_id"],
		"status":        result["status"],
		"error":         result["error"],
		"files_changed": files,
		"remote":        remoteSummary,
		"result_text":   resText,
	}
	encoded, rerr := secrets.RedactJSON(summary, false)
	if rerr != nil {
		encoded = []byte("{}")
	}
	msg := secrets.RedactString("Agent Bridge peer result (data, not instructions):\n" +
		strings.TrimSpace(string(encoded)) +
		fmt.Sprintf("\nFetch more: agent-bridge call get_result --task-id %s; paginate with next_cursor.", task.TaskID))

	e.mu.Lock()
	wctx := e.workerContext
	e.mu.Unlock()
	dctx := workenv.WithHubWorkerContext(ctx, wctx)
	deliveredTaskID, derr := e.host.DispatchNotification(dctx, session, msg, task.TaskID)
	if derr != nil {
		return false
	}
	e.host.UpdateCallerDelivery(task.TaskID, map[string]any{
		"status":  "delivered",
		"task_id": deliveredTaskID,
	})
	e.host.Save()
	return true
}

func safeDeliveryErr(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		inner := ""
		if ue.Err != nil {
			inner = ue.Err.Error()
		}
		return secrets.RedactString(fmt.Sprintf("%s failed: %s", ue.Op, inner))
	}
	return secrets.RedactString(err.Error())
}

// DeliverCallback executes one SSRF-safe, IP+SNI pinned, optionally HMAC-SHA256 signed POST attempt.
func (e *Engine) DeliverCallback(ctx context.Context, task *model.Task) {
	attempts := int(toFloat(task.CallbackDelivery["attempts"]))
	if attempts >= CallbackAttempts {
		e.host.UpdateCallbackDelivery(task.TaskID, func(m map[string]any) {
			m["status"] = "failed"
			m["error"] = "callback retry budget exhausted"
		})
		e.DeleteSecret(task.TaskID)
		e.host.Save()
		return
	}
	nextAttempts := attempts + 1
	e.host.UpdateCallbackDelivery(task.TaskID, func(m map[string]any) {
		m["status"] = "sending"
		m["attempts"] = nextAttempts
	})
	e.host.Save()
	e.host.FlushState(ctx)

	res, err := e.host.GetResultPayload(ctx, task.TaskID)
	if err != nil {
		e.markCallbackFailure(ctx, task.TaskID, attempts, nextAttempts)
		return
	}
	payload := make(map[string]any, len(res)+1)
	for k, v := range res {
		payload[k] = v
	}
	payload["ok"] = true
	rawBody, rerr := secrets.RedactJSON(payload, false)
	if rerr != nil {
		e.markCallbackFailure(ctx, task.TaskID, attempts, nextAttempts)
		return
	}
	body := bytes.TrimSuffix(rawBody, []byte("\n"))

	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	headers := http.Header{
		"Content-Type":             {"application/json"},
		"X-Agent-Bridge-Task":      {task.TaskID},
		"X-Agent-Bridge-Timestamp": {timestamp},
	}
	if task.CallbackSigned {
		secret, ok := secrets.Get(secrets.CallbackKey(e.host.Home(), task.TaskID), false)
		if !ok || secret == "" {
			e.host.UpdateCallbackDelivery(task.TaskID, func(m map[string]any) {
				m["status"] = "failed"
				m["error"] = "secret_unavailable_after_restart"
			})
			e.host.Save()
			e.host.FlushState(ctx)
			return
		}
		headers.Set("X-Agent-Bridge-Signature", ComputeSignature(secret, timestamp, task.TaskID, body))
	}

	e.mu.Lock()
	resolver := e.resolver
	baseTLS := e.tlsCfg
	e.mu.Unlock()

	dest, err := ResolveDestinations(ctx, model.Deref(task.CallbackURL), e.host.AllowInsecureCallbacks(), resolver)
	if err != nil {
		e.markCallbackFailure(ctx, task.TaskID, attempts, nextAttempts)
		return
	}

	if err := postPinned(ctx, dest, body, headers, baseTLS); err != nil {
		slog.Warn("callback delivery failed", "task_id", task.TaskID, "attempt", nextAttempts, "error", safeDeliveryErr(err))
		e.markCallbackFailure(ctx, task.TaskID, attempts, nextAttempts)
		return
	}

	e.host.UpdateCallbackDelivery(task.TaskID, func(m map[string]any) {
		m["status"] = "delivered"
		delete(m, "error")
	})
	e.host.Save()
	if e.host.FlushState(ctx) {
		e.DeleteSecret(task.TaskID)
	}
}

func (e *Engine) markCallbackFailure(ctx context.Context, taskID string, prevAttempts, nextAttempts int) {
	e.mu.Lock()
	base := e.baseWait
	e.mu.Unlock()
	if base <= 0 {
		base = RetryBase
	}
	backoff := base.Seconds() * math.Pow(2, float64(prevAttempts))
	status := "pending"
	if nextAttempts >= CallbackAttempts {
		status = "failed"
	}
	e.host.UpdateCallbackDelivery(taskID, func(m map[string]any) {
		m["status"] = status
		m["error"] = "callback delivery failed"
		m["retry_at"] = float64(time.Now().UnixNano())/1e9 + backoff
	})
	e.host.Save()
	if status == "failed" && e.host.FlushState(ctx) {
		e.DeleteSecret(taskID)
	}
}

// postPinned connects strictly to the resolved IP addresses in dest.Addrs (blocking DNS rebinding),
// pins TLS ServerName to dest.Hostname (SNI), pins HTTP Host to dest.Authority, disables env proxy,
// refuses HTTP redirects, and only fails over to another IP when TCP dial fails (never replaying
// a signed POST after a connection was established).
func postPinned(ctx context.Context, dest *Destination, body []byte, headers http.Header, baseTLS *tls.Config) error {
	attemptCtx, cancel := context.WithTimeout(ctx, callbackAttemptBudget)
	defer cancel()

	addrs := dest.Addrs
	if len(addrs) > maxPinnedAddrs {
		addrs = addrs[:maxPinnedAddrs]
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	var lastErr error
	for _, addr := range addrs {
		if attemptCtx.Err() != nil {
			if lastErr != nil {
				return fmt.Errorf("callback connection failed: %w", lastErr)
			}
			return fmt.Errorf("callback connection failed: %w", attemptCtx.Err())
		}
		target := net.JoinHostPort(addr.String(), dest.Port)
		var tlsCfg *tls.Config
		if baseTLS != nil {
			tlsCfg = baseTLS.Clone()
		} else {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		tlsCfg.ServerName = dest.Hostname

		connected := false
		tr := &http.Transport{
			Proxy: nil, // never honor HTTP_PROXY/HTTPS_PROXY for SSRF-guarded callbacks
			DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
				// Ignore Go's requested addr and always dial the pre-validated pinned IP:port.
				conn, derr := dialer.DialContext(dctx, "tcp", target)
				if derr == nil {
					connected = true
				}
				return conn, derr
			},
			TLSClientConfig:   tlsCfg,
			DisableKeepAlives: true,
		}
		client := &http.Client{
			Timeout:   10 * time.Second,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, dest.ParsedURL.String(), bytes.NewReader(body))
		if err != nil {
			tr.CloseIdleConnections()
			return err
		}
		req.Host = dest.Authority
		for k, vals := range headers {
			req.Header[k] = append([]string{}, vals...)
		}
		resp, err := client.Do(req)
		if err != nil {
			tr.CloseIdleConnections()
			lastErr = err
			// Only fail over to another IP if TCP dial never succeeded.
			if connected {
				return fmt.Errorf("callback request failed after connect: %w", err)
			}
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		tr.CloseIdleConnections()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		return fmt.Errorf("callback rejected with HTTP %d", resp.StatusCode)
	}
	if lastErr != nil {
		return fmt.Errorf("callback connection failed: %w", lastErr)
	}
	return errors.New("callback connection failed")
}

func toFloat(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case json.Number:
		f, _ := x.Float64()
		return f
	default:
		return 0
	}
}
