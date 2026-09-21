package main

import (
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------------------------------------------------------------
// Origin checking (Cross-Site WebSocket Hijacking protection)
// ---------------------------------------------------------------------------
//
// Browser WebSocket clients can only pass credentials via the query string (the
// native WebSocket API cannot set custom headers). A malicious page that knows a
// room URL could therefore open wss://host/api/rooms/stream?token=... on behalf
// of a victim and join/observe a room (Cross-Site WebSocket Hijacking, CSWSH).
// The only reliable browser-side defence is to validate the Origin header,
// which browsers always send and cannot forge.
//
// Policy:
//   - No Origin header  -> allowed. Non-browser clients (curl, backend proxies)
//     do not send Origin and are not subject to CSWSH.
//   - Loopback origin   -> always allowed (localhost / 127.0.0.0/8 / ::1).
//   - Same-host origin  -> allowed (the WebSocket server and the page share a
//     host).
//   - Domain allowlist (SQRLL_VOICE_ALLOWED_DOMAINS)      -> allowed (domain and
//     its subdomains).
//   - Exact origin allowlist (SQRLL_VOICE_ALLOWED_ORIGINS) -> allowed.
//   - Anything else     -> rejected.

// allowedOriginsList is the comma-separated exact-origin allowlist parsed at
// startup.
var allowedOriginsList []string

// allowedDomainsList is the comma-separated domain allowlist parsed at startup.
var allowedDomainsList []string

// checkOrigin implements the CSWSH policy described above.
func checkOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}

	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.Host == "" {
		return false
	}

	// Loopback origins are always allowed. Any attacker able to serve a page
	// from the victim's own loopback address already has local code execution,
	// so CSWSH from there adds no further threat. This keeps local development
	// (e.g. a frontend on localhost:3000 talking to this server on
	// localhost:8082) working with zero configuration.
	if isLoopbackHost(u.Hostname()) {
		return true
	}

	// Same host as the request itself (modulo port/scheme defaults the operator
	// controls).
	if canonicalHost(u.Host) == canonicalHost(r.Host) {
		return true
	}

	// Explicit domain allowlist (matches the domain and any subdomain).
	for _, d := range allowedDomainsList {
		if hostMatchesDomain(u.Hostname(), d) {
			return true
		}
	}

	// Explicit exact-origin allowlist.
	if co, ok := canonicalOrigin(origin); ok {
		for _, allowed := range allowedOriginsList {
			if a, ok := canonicalOrigin(allowed); ok && a == co {
				return true
			}
		}
	}

	return false
}

// isLoopbackHost reports whether host is a loopback address: "localhost",
// any 127.0.0.0/8 address, or ::1.
func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// hostMatchesDomain reports whether host equals domain or is a subdomain of it
// (e.g. host "voice.sqrll.net" matches domain "sqrll.net").
func hostMatchesDomain(host, domain string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return false
	}
	if host == domain {
		return true
	}
	return strings.HasSuffix(host, "."+domain)
}

// canonicalOrigin normalizes an origin to "scheme://host" (lowercase, default
// ports dropped) so "https://Example.com", "https://example.com:443" and
// "https://example.com/" all compare equal. ok is false if the value is not a
// valid http(s) origin.
func canonicalOrigin(o string) (string, bool) {
	u, err := url.Parse(o)
	if err != nil {
		return "", false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", false
	}
	if u.Host == "" {
		return "", false
	}
	return u.Scheme + "://" + canonicalHost(u.Host), true
}

// canonicalHost lowercases a host[:port] and drops default HTTP(S) ports so
// "example.com", "example.com:80" and "example.com:443" compare equal.
func canonicalHost(hostport string) string {
	h := strings.ToLower(strings.TrimSpace(hostport))
	host, port, err := net.SplitHostPort(h)
	if err != nil {
		return h
	}
	if port == "80" || port == "443" {
		return host
	}
	return h
}

// ---------------------------------------------------------------------------
// Connection and rate limiting
// ---------------------------------------------------------------------------

var (
	connLimit         *connectionLimiter
	rateLimit         *ipRateLimiter
	trustProxyHeaders bool
)

// connectionLimiter caps the number of concurrently-open WebSocket connections
// so a flood of connections cannot exhaust goroutines/memory.
type connectionLimiter struct {
	max int64
	cur atomic.Int64
}

func newConnectionLimiter(max int) *connectionLimiter {
	return &connectionLimiter{max: int64(max)}
}

func (c *connectionLimiter) acquire() bool {
	if c == nil || c.max <= 0 {
		return true
	}
	for {
		cur := c.cur.Load()
		if cur >= c.max {
			return false
		}
		if c.cur.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (c *connectionLimiter) release() {
	if c == nil {
		return
	}
	c.cur.Add(-1)
}

// ipRateLimiter is a fixed-window per-IP rate limiter. It limits how many
// requests an IP may make per window (used to blunt connection flooding and
// API-key/token brute-forcing).
type ipRateLimiter struct {
	mu      sync.Mutex
	max     int
	window  time.Duration
	entries map[string]*ipRateEntry
}

type ipRateEntry struct {
	count   int
	resetAt time.Time
}

func newIPRateLimiter(max int, window time.Duration) *ipRateLimiter {
	return &ipRateLimiter{
		max:     max,
		window:  window,
		entries: make(map[string]*ipRateEntry),
	}
}

func (l *ipRateLimiter) allow(ip string) bool {
	if l == nil || l.max <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	e, ok := l.entries[ip]
	if !ok || !now.Before(e.resetAt) {
		l.entries[ip] = &ipRateEntry{count: 1, resetAt: now.Add(l.window)}
		return true
	}
	if e.count >= l.max {
		return false
	}
	e.count++

	// Opportunistically prune expired entries so a large IP population does not
	// grow the map without bound.
	if len(l.entries) > 8192 {
		for k, v := range l.entries {
			if !now.Before(v.resetAt) {
				delete(l.entries, k)
			}
		}
	}
	return true
}

// clientIP returns the remote client's IP. When the server is deployed behind a
// reverse proxy (Cloudflare etc.) and SQRLL_VOICE_TRUST_PROXY_HEADERS is set,
// the original client address is taken from the proxy headers; otherwise the
// direct peer address is used (safe even when the server is directly exposed,
// because those headers can be spoofed without a trusted proxy).
func clientIP(r *http.Request) string {
	if trustProxyHeaders {
		if ip := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); ip != "" {
			return ip
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if i := strings.IndexByte(xff, ','); i >= 0 {
				return strings.TrimSpace(xff[:i])
			}
			return strings.TrimSpace(xff)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// limitConnections rejects new WebSocket upgrades once the global connection cap
// is reached. It releases its slot when the handler returns (i.e. when the
// WebSocket closes).
func limitConnections(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !connLimit.acquire() {
			writeJSONError(w, "Server at capacity", http.StatusServiceUnavailable)
			return
		}
		defer connLimit.release()
		next(w, r)
	}
}

// limitRate rejects clients that make requests faster than the per-IP budget.
func limitRate(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !rateLimit.allow(clientIP(r)) {
			writeJSONError(w, "Too many requests", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

// ---------------------------------------------------------------------------
// Input validation
// ---------------------------------------------------------------------------

const (
	maxRoomIDLen = 128
	maxUserIDLen = 255 // must fit in the 1-byte length prefix of the audio framing
	maxTokenLen  = 512
)

// containsControl reports whether s contains any control characters (which could
// be used for log injection or terminal escape forgery via user-controlled
// identifiers).
func containsControl(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0
}

func validRoomID(s string) bool {
	return s != "" && len(s) <= maxRoomIDLen && !containsControl(s)
}

func validUserID(s string) bool {
	return s != "" && len(s) <= maxUserIDLen && !containsControl(s)
}

func validToken(s string) bool {
	return s != "" && len(s) <= maxTokenLen
}

// validMode restricts the signaling mode to a known set. The mode value travels
// from untrusted JSON into both control flow and logs, so anything outside the
// set is treated as the MSE fallback ("").
func validMode(mode string) string {
	switch mode {
	case "mse", "webrtc", "sfu":
		return mode
	default:
		return ""
	}
}

// ---------------------------------------------------------------------------
// Panic recovery for background goroutines
// ---------------------------------------------------------------------------
//
// Several code paths run in goroutines that net/http's built-in panic recovery
// does NOT cover (SFU relay loops, the heartbeat pinger, and the idle-room
// timer). A panic in one of those would crash the whole process — and because
// the triggering data often comes from a remote client, that is a
// crash-DoS vector. safeRun / goSafe contain those panics to a single goroutine.

// safeRun runs fn, recovering from any panic and logging it.
func safeRun(fn func()) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("recovered from panic in background goroutine: %v", r)
		}
	}()
	fn()
}

// goSafe runs fn in a new goroutine with panic recovery.
func goSafe(fn func()) {
	go safeRun(fn)
}
