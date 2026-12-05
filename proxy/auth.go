// Copyright 2026 The tcp-pep-go Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package proxy

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"tcp-pep-go/obs"
)

// AuthRole represents the permission scope associated with an API key.
type AuthRole uint8

const (
	// RoleNone indicates unauthenticated access.
	RoleNone AuthRole = iota
	// RoleRead permits read-only monitoring queries (GET /stats, /metrics/hf, /link, Redis read commands).
	RoleRead
	// RoleAdmin permits both read-only monitoring and mutating control operations (POST /link).
	RoleAdmin
)

type hashedKey struct {
	digest [sha256.Size]byte
	role   AuthRole
}

// APIKeyConfig configures zero-downtime multi-key API authentication for on-premise deployments.
type APIKeyConfig struct {
	// StaticKeys are pre-loaded keys (e.g. from TCP_PEP_API_KEY env var).
	// Optional prefix "read:" restricts a key to read-only endpoints; "admin:" or no prefix grants full access.
	StaticKeys []string
	// KeyFile is an optional path to a newline-delimited key file supporting multiple overlapping keys
	// for zero-downtime rotation without forced expiration.
	KeyFile string
	// AutoInit creates KeyFile with a cryptographically random 256-bit key (0600 permissions)
	// when KeyFile is specified and does not yet exist.
	AutoInit bool
	// MaxFailuresPerMinute limits consecutive auth failures per remote IP (default: 20).
	MaxFailuresPerMinute int
}

// APIKeyAuthenticator validates API keys using constant-time SHA-256 comparison,
// supports overlapping multi-key hot reload on SIGHUP or file changes, and rate-limits brute-force attempts.
type APIKeyAuthenticator struct {
	cfg APIKeyConfig

	mu          sync.RWMutex
	keys        []hashedKey
	fileModTime time.Time
	telemetry   *obs.Telemetry

	failMu   sync.Mutex
	failures map[string][]time.Time
}

// SetTelemetry attaches an OpenTelemetry collector for recording auth failure metrics.
func (a *APIKeyAuthenticator) SetTelemetry(t *obs.Telemetry) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.telemetry = t
	a.mu.Unlock()
}

func (a *APIKeyAuthenticator) getTelemetry() *obs.Telemetry {
	if a == nil {
		return nil
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.telemetry
}

// NewAPIKeyAuthenticator builds an APIKeyAuthenticator from cfg.
func NewAPIKeyAuthenticator(cfg APIKeyConfig) (*APIKeyAuthenticator, error) {
	if cfg.MaxFailuresPerMinute <= 0 {
		cfg.MaxFailuresPerMinute = 20
	}

	a := &APIKeyAuthenticator{
		cfg:      cfg,
		failures: make(map[string][]time.Time),
	}

	if err := a.Reload(); err != nil {
		return nil, err
	}
	return a, nil
}

// Enabled reports whether at least one API key is configured.
func (a *APIKeyAuthenticator) Enabled() bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.keys) > 0
}

// KeyCount returns the number of active API keys currently loaded.
func (a *APIKeyAuthenticator) KeyCount() int {
	if a == nil {
		return 0
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return len(a.keys)
}

// Reload reloads keys from StaticKeys and KeyFile (creating KeyFile automatically if AutoInit is true).
// Multiple keys may coexist in KeyFile to allow zero-downtime key rollover on-premise.
func (a *APIKeyAuthenticator) Reload() error {
	var parsed []hashedKey

	for _, raw := range a.cfg.StaticKeys {
		if hk, ok := parseKeySpec(raw); ok {
			parsed = append(parsed, hk)
		}
	}

	var modTime time.Time
	if a.cfg.KeyFile != "" {
		if _, err := os.Stat(a.cfg.KeyFile); errors.Is(err, os.ErrNotExist) && a.cfg.AutoInit {
			generated, genErr := generateRandomAPIKey()
			if genErr != nil {
				return fmt.Errorf("auto-generate API key: %w", genErr)
			}
			if err := os.MkdirAll(filepath.Dir(a.cfg.KeyFile), 0o700); err != nil {
				return fmt.Errorf("create API key directory: %w", err)
			}
			content := "# Auto-generated tcp-pep-go API key file (0600).\n" +
				"# Add a new line for zero-downtime key rotation, then remove the old line after clients migrate.\n" +
				"# Optional prefixes: 'read:<key>' (read-only) or 'admin:<key>' (full control).\n" +
				"admin:" + generated + "\n"
			if err := writeFileAtomic(a.cfg.KeyFile, []byte(content), 0o600); err != nil {
				return fmt.Errorf("write auto-generated API key file: %w", err)
			}
			log.Printf("[Auth] Auto-initialized API key file at %s (permissions 0600). Distribute the key securely to monitoring clients.", a.cfg.KeyFile)
		}

		info, err := os.Stat(a.cfg.KeyFile)
		if err != nil {
			return fmt.Errorf("stat API key file %s: %w", a.cfg.KeyFile, err)
		}
		if info.Mode().Perm()&0o077 != 0 {
			log.Printf("[Auth] WARNING: API key file %s has overly permissive mode %o (recommended: 0600)", a.cfg.KeyFile, info.Mode().Perm())
		}
		modTime = info.ModTime()

		fileKeys, err := loadKeysFromFile(a.cfg.KeyFile)
		if err != nil {
			return err
		}
		parsed = append(parsed, fileKeys...)
	}

	a.mu.Lock()
	a.keys = parsed
	a.fileModTime = modTime
	a.mu.Unlock()
	return nil
}

// maybeReloadFromFile checks whether KeyFile has changed on disk and reloads it seamlessly.
func (a *APIKeyAuthenticator) maybeReloadFromFile() {
	if a == nil || a.cfg.KeyFile == "" {
		return
	}
	info, err := os.Stat(a.cfg.KeyFile)
	if err != nil {
		return
	}
	a.mu.RLock()
	unchanged := info.ModTime().Equal(a.fileModTime)
	a.mu.RUnlock()
	if unchanged {
		return
	}
	if err := a.Reload(); err != nil {
		log.Printf("[Auth] Hot-reload of %s failed (keeping active keys): %v", a.cfg.KeyFile, err)
	} else {
		log.Printf("[Auth] Hot-reloaded %d API key(s) from %s", a.KeyCount(), a.cfg.KeyFile)
	}
}

// Authenticate validates candidate against all active keys using constant-time comparison.
// Returns the highest matching AuthRole and true if valid.
func (a *APIKeyAuthenticator) Authenticate(candidate string) (AuthRole, bool) {
	if a == nil {
		return RoleAdmin, true
	}
	a.maybeReloadFromFile()

	a.mu.RLock()
	keys := a.keys
	a.mu.RUnlock()

	if len(keys) == 0 {
		return RoleAdmin, true
	}
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return RoleNone, false
	}

	candHash := sha256.Sum256([]byte(candidate))
	matchedRole := RoleNone
	for _, k := range keys {
		if subtle.ConstantTimeCompare(candHash[:], k.digest[:]) == 1 {
			if k.role > matchedRole {
				matchedRole = k.role
			}
		}
	}
	return matchedRole, matchedRole != RoleNone
}

// CheckRateLimit reports whether remoteAddr has exceeded failed-auth rate limits.
func (a *APIKeyAuthenticator) CheckRateLimit(remoteAddr string) bool {
	if a == nil || a.cfg.MaxFailuresPerMinute <= 0 {
		return false
	}
	ip := extractRemoteIP(remoteAddr)
	cutoff := time.Now().Add(-1 * time.Minute)

	a.failMu.Lock()
	defer a.failMu.Unlock()

	stamps := a.failures[ip]
	kept := stamps[:0]
	for _, ts := range stamps {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(a.failures, ip)
		return false
	}
	a.failures[ip] = kept
	return len(kept) >= a.cfg.MaxFailuresPerMinute
}

// RecordFailure logs a failed authentication attempt for remoteAddr.
func (a *APIKeyAuthenticator) RecordFailure(remoteAddr string) {
	if a == nil {
		return
	}
	ip := extractRemoteIP(remoteAddr)
	now := time.Now()
	cutoff := now.Add(-1 * time.Minute)

	a.failMu.Lock()
	defer a.failMu.Unlock()

	stamps := a.failures[ip]
	kept := stamps[:0]
	for _, ts := range stamps {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	a.failures[ip] = kept
}

// ExtractHTTPAPIKey reads an API key from Authorization: Bearer <token> or X-API-Key header.
// Query string keys are intentionally NOT supported to avoid leaking secrets into logs.
func ExtractHTTPAPIKey(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return strings.TrimSpace(r.Header.Get("X-API-Key"))
}

// WrapHTTP wraps an HTTP handler with API key authentication, role authorization,
// structured audit logging, OTel failure metrics, and brute-force rate limiting.
func (a *APIKeyAuthenticator) WrapHTTP(requiredRole AuthRole, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a == nil || !a.Enabled() {
			next(w, r)
			return
		}
		ctx := r.Context()
		remoteIP := extractRemoteIP(r.RemoteAddr)
		tel := a.getTelemetry()

		if a.CheckRateLimit(r.RemoteAddr) {
			tel.RecordAuthFailure(ctx, "http", "rate_limited")
			obs.Audit(ctx, "http_auth_rate_limited",
				slog.String("remote_ip", remoteIP),
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
			)
			w.Header().Set("Retry-After", "60")
			http.Error(w, "Too many authentication failures", http.StatusTooManyRequests)
			return
		}

		token := ExtractHTTPAPIKey(r)
		role, ok := a.Authenticate(token)
		if !ok {
			a.RecordFailure(r.RemoteAddr)
			tel.RecordAuthFailure(ctx, "http", "invalid_key")
			obs.Audit(ctx, "http_auth_failed",
				slog.String("remote_ip", remoteIP),
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
			)
			w.Header().Set("WWW-Authenticate", `Bearer realm="tcp-pep-go"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if role < requiredRole {
			tel.RecordAuthFailure(ctx, "http", "insufficient_scope")
			obs.Audit(ctx, "http_auth_forbidden",
				slog.String("remote_ip", remoteIP),
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
			)
			http.Error(w, "Forbidden: insufficient API key scope", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func parseKeySpec(raw string) (hashedKey, bool) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") {
		return hashedKey{}, false
	}
	role := RoleAdmin
	secret := line
	switch {
	case strings.HasPrefix(line, "read:"):
		role = RoleRead
		secret = strings.TrimSpace(strings.TrimPrefix(line, "read:"))
	case strings.HasPrefix(line, "admin:"):
		role = RoleAdmin
		secret = strings.TrimSpace(strings.TrimPrefix(line, "admin:"))
	}
	if secret == "" {
		return hashedKey{}, false
	}
	return hashedKey{
		digest: sha256.Sum256([]byte(secret)),
		role:   role,
	}, true
}

func loadKeysFromFile(path string) ([]hashedKey, error) {
	//nolint:gosec
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open API key file %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	var keys []hashedKey
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if hk, ok := parseKeySpec(scanner.Text()); ok {
			keys = append(keys, hk)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read API key file %s: %w", path, err)
	}
	return keys, nil
}

func generateRandomAPIKey() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func extractRemoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}
