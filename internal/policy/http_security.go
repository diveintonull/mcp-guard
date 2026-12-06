package policy

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// NewAuthToken generates a 256-bit cryptographically random hex bearer token.
func NewAuthToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("mcp-guard: crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(b[:])
}

// NewHITLID generates a 128-bit cryptographically random HITL approval request ID.
func NewHITLID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("mcp-guard: crypto/rand failed: %v", err))
	}
	return "hitl-" + hex.EncodeToString(b[:])
}

// ValidateLocalhostHost rejects requests whose Host header is not loopback (or explicitly allowed),
// protecting local control-plane endpoints against DNS rebinding attacks.
func ValidateLocalhostHost(r *http.Request, extraAllowed ...string) error {
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return errors.New("missing Host header")
	}
	hostname := extractHostname(host)
	if isAllowedLoopbackHost(hostname) {
		return nil
	}
	for _, a := range extraAllowed {
		if strings.EqualFold(hostname, strings.TrimSpace(a)) {
			return nil
		}
	}
	return fmt.Errorf("disallowed Host header %q (DNS rebinding protection)", host)
}

// ValidateOrigin blocks cross-site browser requests (CSRF) via Origin and Sec-Fetch-Site checks.
func ValidateOrigin(r *http.Request) error {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs == "cross-site" {
		return errors.New("cross-site request blocked (Sec-Fetch-Site)")
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return nil
	}
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid Origin header %q", origin)
	}
	if !isAllowedLoopbackHost(extractHostname(u.Host)) {
		return fmt.Errorf("cross-origin request blocked (%q)", origin)
	}
	if !strings.EqualFold(u.Host, strings.TrimSpace(r.Host)) {
		return fmt.Errorf("origin %q does not match Host %q", u.Host, r.Host)
	}
	return nil
}

// ValidateBearerToken performs constant-time verification of the Authorization: Bearer header.
// Fails closed if expectedToken is empty.
func ValidateBearerToken(r *http.Request, expectedToken string) error {
	if expectedToken == "" {
		return errors.New("server auth token is not configured")
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if len(authz) <= len(prefix) || !strings.EqualFold(authz[:len(prefix)], prefix) {
		return errors.New("missing Bearer token")
	}
	provided := strings.TrimSpace(authz[len(prefix):])
	if subtle.ConstantTimeCompare([]byte(provided), []byte(expectedToken)) != 1 {
		return errors.New("invalid Bearer token")
	}
	return nil
}

// RequireJSONContentType enforces Content-Type: application/json on mutating POST/PUT/PATCH requests,
// preventing simple HTML form / text/plain CSRF payloads.
func RequireJSONContentType(r *http.Request) error {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return errors.New("Content-Type: application/json is required")
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return fmt.Errorf("unsupported Content-Type %q (require application/json)", ct)
	}
	return nil
}

func extractHostname(hostport string) string {
	hostport = strings.TrimSpace(hostport)
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.ToLower(strings.Trim(h, "[]"))
	}
	return strings.ToLower(strings.Trim(hostport, "[]"))
}

func isAllowedLoopbackHost(hostname string) bool {
	switch strings.ToLower(hostname) {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}
