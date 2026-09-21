package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// GetPort returns the port (without the leading colon) the server listens on.
// It defaults to 8082 and is configurable via SQRLL_VOICE_PORT.
func GetPort() string {
	port := os.Getenv("SQRLL_VOICE_PORT")
	if port == "" {
		port = "8082" // Fallback
	}

	return port
}

// GetAddress returns the bind address for the server. It is configurable via
// SQRLL_VOICE_ADDRESS. An empty value (the default) means "all interfaces",
// which is equivalent to the previous "*" behavior.
func GetAddress() string {
	return os.Getenv("SQRLL_VOICE_ADDRESS")
}

func GetAPIKey() string {
	return os.Getenv("SQRLL_VOICE_API_KEY")
}

// GetMaxScreenSharesPerRoom returns the hard cap on concurrent screen shares
// per room. It defaults to 5 and is configurable via the
// SQRLL_MAX_SCREENSHARES_PER_ROOM environment variable (non-positive or
// non-numeric values fall back to the default).
func GetMaxScreenSharesPerRoom() int {
	raw := os.Getenv("SQRLL_MAX_SCREENSHARES_PER_ROOM")
	if raw == "" {
		return 5
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 5
	}
	return n
}

// GetAllowedOrigins returns the comma-separated allowlist of exact origins that
// may open WebSocket connections (see checkOrigin). Empty means "no extra
// origins" (loopback and same-origin are always allowed, as are any domains in
// SQRLL_VOICE_ALLOWED_DOMAINS).
func GetAllowedOrigins() []string {
	raw := os.Getenv("SQRLL_VOICE_ALLOWED_ORIGINS")
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, strings.ToLower(p))
		}
	}
	return out
}

// GetAllowedDomains returns the comma-separated list of domains (and their
// subdomains) that may open WebSocket connections (see checkOrigin). Each entry
// may be a bare domain ("sqrll.net", "voice.sqrll.net") or a full origin
// ("https://voice.sqrll.net"), in which case only the host is taken. Empty
// means no extra domains.
func GetAllowedDomains() []string {
	raw := os.Getenv("SQRLL_VOICE_ALLOWED_DOMAINS")
	if raw == "" {
		return nil
	}
	out := make([]string, 0, len(strings.Split(raw, ",")))
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		// Tolerate a full origin being pasted in; keep only the hostname.
		if u, err := url.Parse(p); err == nil && u.Hostname() != "" &&
			(u.Scheme == "http" || u.Scheme == "https") {
			p = u.Hostname()
		}
		out = append(out, strings.ToLower(p))
	}
	return out
}

// GetMaxConnections returns the global cap on concurrent WebSocket connections.
// Defaults to 1000.
func GetMaxConnections() int {
	raw := os.Getenv("SQRLL_VOICE_MAX_CONNECTIONS")
	if raw == "" {
		return 1000
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 1000
	}
	return n
}

// GetRateLimitPerMinute returns how many requests a single IP may make per
// minute before being rejected. The default (600) is generous enough for many
// clients sharing one source IP (e.g. behind a reverse proxy), while still
// blunting token/API-key brute-forcing and connection floods.
func GetRateLimitPerMinute() int {
	raw := os.Getenv("SQRLL_VOICE_RATE_LIMIT_PER_MINUTE")
	if raw == "" {
		return 600
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 600
	}
	return n
}

// GetTrustProxyHeaders reports whether client IPs should be read from
// CF-Connecting-IP / X-Forwarded-For. Only enable this behind a trusted reverse
// proxy — with a directly reachable server those headers can be spoofed.
func GetTrustProxyHeaders() bool {
	return strings.EqualFold(os.Getenv("SQRLL_VOICE_TRUST_PROXY_HEADERS"), "true")
}

// secureEqual compares two strings in constant time. It hashes both inputs
// first, so the comparison cost no longer depends on the input length (no
// length-based timing side channel when checking API keys or room tokens).
func secureEqual(a, b string) bool {
	ah := sha256.Sum256([]byte(a))
	bh := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ah[:], bh[:]) == 1
}
