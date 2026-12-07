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
	"context"
	"crypto/rsa"
	"crypto/tls"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tcp-pep-go/hf"

	"github.com/redis/go-redis/v9"
)

type stubPEP struct {
	eng *hf.Engine
}

func (s *stubPEP) GetSessions() map[uint16]*Session {
	return map[uint16]*Session{}
}

func (s *stubPEP) GetHFEngine() *hf.Engine {
	return s.eng
}

func TestIsLoopbackListenAddr(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:8080", true},
		{"[::1]:8080", true},
		{"localhost:6379", true},
		{":8080", false},
		{"0.0.0.0:8080", false},
		{"192.168.1.10:8080", false},
		{"invalid", false},
	}
	for _, tc := range cases {
		if got := IsLoopbackListenAddr(tc.addr); got != tc.want {
			t.Errorf("IsLoopbackListenAddr(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestTLSManagerAutoPersistAndRenew(t *testing.T) {
	dir := t.TempDir()

	// 0. Reject RSA key sizes below 3072 bits
	if _, err := NewTLSManager(TLSConfig{
		AutoSelfSigned: true,
		KeyBits:        2048,
	}); err == nil {
		t.Fatalf("expected NewTLSManager to reject RSA key size < 3072 bits")
	}

	// 1. First boot generates and persists RSA 3072-bit cert with 0600 permissions
	mgr1, err := NewTLSManager(TLSConfig{
		AutoSelfSigned: true,
		AutoDir:        dir,
		ExtraHosts:     []string{"pep-monitor.local", "10.10.0.1"},
		Validity:       24 * time.Hour,
		RenewBefore:    1 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewTLSManager(1) failed: %v", err)
	}
	fp1 := mgr1.FingerprintSHA256()
	cert1, err := mgr1.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate(1) failed: %v", err)
	}
	rsaPub1, ok := cert1.Leaf.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatalf("expected *rsa.PublicKey, got %T", cert1.Leaf.PublicKey)
	}
	if rsaPub1.N.BitLen() != 3072 {
		t.Fatalf("expected default RSA key length 3072 bits, got %d", rsaPub1.N.BitLen())
	}
	mgr1.Close()

	if fp1 == "" {
		t.Fatalf("expected non-empty SHA-256 fingerprint")
	}

	keyInfo, err := os.Stat(filepath.Join(dir, "monitor.key"))
	if err != nil {
		t.Fatalf("persisted key missing: %v", err)
	}
	if keyInfo.Mode().Perm() != 0o600 {
		t.Errorf("expected persisted key mode 0600, got %o", keyInfo.Mode().Perm())
	}

	// 2. Restart with same AutoDir reuses the exact same fingerprint (stable for on-prem pinning)
	mgr2, err := NewTLSManager(TLSConfig{
		AutoSelfSigned: true,
		AutoDir:        dir,
		Validity:       24 * time.Hour,
		RenewBefore:    1 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewTLSManager(2) failed: %v", err)
	}
	defer mgr2.Close()

	if mgr2.FingerprintSHA256() != fp1 {
		t.Errorf("expected persisted fingerprint %s to survive restart, got %s", fp1, mgr2.FingerprintSHA256())
	}

	// 3. When remaining validity <= RenewBefore, auto-renewal rotates cert seamlessly
	mgr3, err := NewTLSManager(TLSConfig{
		AutoSelfSigned: true,
		AutoDir:        dir,
		Validity:       48 * time.Hour,
		RenewBefore:    36 * time.Hour, // existing 24h cert is within 36h renew window
	})
	if err != nil {
		t.Fatalf("NewTLSManager(3) failed: %v", err)
	}
	fp3 := mgr3.FingerprintSHA256()
	mgr3.Close()

	if fp3 == fp1 {
		t.Errorf("expected expiring cert to be automatically renewed with a new fingerprint")
	}

	// 4. Raising KeyBits (e.g. 4096) automatically regenerates a persisted 3072-bit cert
	mgr4, err := NewTLSManager(TLSConfig{
		AutoSelfSigned: true,
		AutoDir:        dir,
		KeyBits:        4096,
		Validity:       48 * time.Hour,
		RenewBefore:    1 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewTLSManager(4) with 4096-bit RSA failed: %v", err)
	}
	defer mgr4.Close()

	cert4, err := mgr4.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate(4) failed: %v", err)
	}
	rsaPub4, ok := cert4.Leaf.PublicKey.(*rsa.PublicKey)
	if !ok || rsaPub4.N.BitLen() != 4096 {
		t.Fatalf("expected upgraded RSA 4096-bit cert, got %T (%v)", cert4.Leaf.PublicKey, rsaPub4)
	}
	if mgr4.FingerprintSHA256() == fp3 {
		t.Errorf("expected persisted 3072-bit cert to be upgraded when KeyBits=4096")
	}
}

func TestHTTPServerHTTPSAPIKeyScopesRotationAndRateLimit(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "api.keys")

	// Auto-initialize key file (0600) on first boot
	auth, err := NewAPIKeyAuthenticator(APIKeyConfig{
		KeyFile:              keyFile,
		AutoInit:             true,
		MaxFailuresPerMinute: 4,
	})
	if err != nil {
		t.Fatalf("NewAPIKeyAuthenticator failed: %v", err)
	}
	if !auth.Enabled() || auth.KeyCount() != 1 {
		t.Fatalf("expected 1 auto-generated API key, got enabled=%v count=%d", auth.Enabled(), auth.KeyCount())
	}

	// Verify 0600 permissions and write overlapping read + admin keys for testing
	info, err := os.Stat(keyFile)
	if err != nil {
		t.Fatalf("stat keyFile failed: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("expected keyFile perm 0600, got %o", info.Mode().Perm())
	}

	const (
		readKey   = "read-only-monitor-key-001"
		adminKey1 = "admin-key-v1-secret"
		adminKey2 = "admin-key-v2-secret"
	)
	initialContent := "# test keys\nread:" + readKey + "\nadmin:" + adminKey1 + "\n"
	if err := os.WriteFile(keyFile, []byte(initialContent), 0o600); err != nil {
		t.Fatalf("write keyFile failed: %v", err)
	}
	if err := auth.Reload(); err != nil {
		t.Fatalf("auth.Reload failed: %v", err)
	}

	tlsMgr, err := NewTLSManager(TLSConfig{AutoSelfSigned: true})
	if err != nil {
		t.Fatalf("NewTLSManager failed: %v", err)
	}
	defer tlsMgr.Close()

	eng := hf.NewEngine(hf.DefaultConfig())
	srv := NewHTTPServer("127.0.0.1:0", "", "", &stubPEP{eng: eng})
	srv.SetTLSManager(tlsMgr)
	srv.SetAuthenticator(auth)
	if err := srv.Start(); err != nil {
		t.Fatalf("HTTPServer.Start failed: %v", err)
	}
	defer srv.Stop()

	baseURL := "https://" + srv.Addr()
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: true, //nolint:gosec // self-signed test cert
			},
		},
	}

	doReq := func(method, path, headerName, headerVal, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, baseURL+path, strings.NewReader(body))
		if err != nil {
			t.Fatalf("NewRequest failed: %v", err)
		}
		if headerName != "" {
			req.Header.Set(headerName, headerVal)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("HTTP %s %s failed: %v", method, path, err)
		}
		return resp
	}

	// 1. Reject unauthenticated request with 401
	resp := doReq(http.MethodGet, "/stats", "", "", "")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without key, got %d", resp.StatusCode)
	}

	// 2. Read-only key succeeds on GET /stats, /metrics/hf, /link via X-API-Key and checks security headers
	resp = doReq(http.MethodGet, "/metrics/hf", "X-API-Key", readKey, "")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for read key on GET /metrics/hf, got %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Strict-Transport-Security") == "" {
		t.Errorf("missing expected security headers: %v", resp.Header)
	}

	// 3. Read-only key is forbidden (403) on mutating POST /link
	resp = doReq(http.MethodPost, "/link", "Authorization", "Bearer "+readKey, `{"effective_bps":1200}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for read key on POST /link, got %d", resp.StatusCode)
	}

	// 4. Admin key v1 succeeds on POST /link
	resp = doReq(http.MethodPost, "/link", "Authorization", "Bearer "+adminKey1, `{"effective_bps":1200}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for admin key v1 on POST /link, got %d", resp.StatusCode)
	}

	// 5. Overlapping zero-downtime key rotation: add adminKey2 while keeping adminKey1
	time.Sleep(15 * time.Millisecond) // ensure file mtime advances on filesystems with coarse timestamps
	overlapContent := "read:" + readKey + "\nadmin:" + adminKey1 + "\nadmin:" + adminKey2 + "\n"
	if err := os.WriteFile(keyFile, []byte(overlapContent), 0o600); err != nil {
		t.Fatalf("write overlap keyFile failed: %v", err)
	}
	if err := srv.ReloadSecurity(); err != nil {
		t.Fatalf("ReloadSecurity failed: %v", err)
	}
	for _, k := range []string{adminKey1, adminKey2} {
		r := doReq(http.MethodGet, "/stats", "Authorization", "Bearer "+k, "")
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("expected overlapping key %q to succeed with 200, got %d", k, r.StatusCode)
		}
	}

	// Remove adminKey1 -> only adminKey2 works
	if err := os.WriteFile(keyFile, []byte("admin:"+adminKey2+"\n"), 0o600); err != nil {
		t.Fatalf("write rotated keyFile failed: %v", err)
	}
	if err := srv.ReloadSecurity(); err != nil {
		t.Fatalf("ReloadSecurity(2) failed: %v", err)
	}
	resp = doReq(http.MethodGet, "/stats", "Authorization", "Bearer "+adminKey2, "")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected new key v2 to succeed, got %d", resp.StatusCode)
	}

	// 6. Oversized POST /link body (>16KB) rejected with 400
	bigBody := `{"modulation":"` + strings.Repeat("A", 20*1024) + `"}`
	resp = doReq(http.MethodPost, "/link", "Authorization", "Bearer "+adminKey2, bigBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on oversized POST /link body, got %d", resp.StatusCode)
	}

	// 7. Reject TLS 1.1 handshake (TLS 1.2+ enforced)
	legacyClient := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MaxVersion:         tls.VersionTLS11, // intentionally testing rejection of TLS 1.1
				InsecureSkipVerify: true,             //nolint:gosec // self-signed test cert
			},
		},
	}
	if r, err := legacyClient.Get(baseURL + "/stats"); err == nil {
		_ = r.Body.Close()
		t.Fatalf("expected TLS 1.1 connection to be rejected")
	}

	// 8. Rate-limiting after repeated auth failures (MaxFailuresPerMinute=4, already had 1 failure above)
	var lastStatus int
	for i := 0; i < 5; i++ {
		r := doReq(http.MethodGet, "/stats", "Authorization", "Bearer wrong-key", "")
		lastStatus = r.StatusCode
		_ = r.Body.Close()
	}
	if lastStatus != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests after repeated failures, got %d", lastStatus)
	}
}

func TestRedisServerAuthAndTLS(t *testing.T) {
	auth, err := NewAPIKeyAuthenticator(APIKeyConfig{
		StaticKeys: []string{"read:redis-secret-token"},
	})
	if err != nil {
		t.Fatalf("NewAPIKeyAuthenticator failed: %v", err)
	}
	tlsMgr, err := NewTLSManager(TLSConfig{AutoSelfSigned: true})
	if err != nil {
		t.Fatalf("NewTLSManager failed: %v", err)
	}
	defer tlsMgr.Close()

	rs := NewRedisServer("127.0.0.1:0", &stubPEP{})
	rs.SetAuthenticator(auth)
	rs.SetTLSManager(tlsMgr)
	if err := rs.Start(); err != nil {
		t.Fatalf("RedisServer.Start failed: %v", err)
	}
	defer rs.Stop()

	ctx := context.Background()
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, //nolint:gosec // self-signed test cert
	}

	// 1. Unauthenticated client fails with NOAUTH
	noAuthClient := redis.NewClient(&redis.Options{
		Addr:      rs.Addr(),
		TLSConfig: tlsCfg,
	})
	defer func() { _ = noAuthClient.Close() }()
	if _, err := noAuthClient.Ping(ctx).Result(); err == nil || !strings.Contains(err.Error(), "NOAUTH") {
		t.Fatalf("expected NOAUTH error without password, got %v", err)
	}

	// 2. Wrong password fails with WRONGPASS
	badAuthClient := redis.NewClient(&redis.Options{
		Addr:      rs.Addr(),
		Password:  "wrong-pass",
		TLSConfig: tlsCfg,
	})
	defer func() { _ = badAuthClient.Close() }()
	if _, err := badAuthClient.Ping(ctx).Result(); err == nil || !strings.Contains(err.Error(), "WRONGPASS") {
		t.Fatalf("expected WRONGPASS error with invalid password, got %v", err)
	}

	// 3. Valid password over TLS succeeds
	goodClient := redis.NewClient(&redis.Options{
		Addr:      rs.Addr(),
		Password:  "redis-secret-token",
		TLSConfig: tlsCfg,
	})
	defer func() { _ = goodClient.Close() }()
	pong, err := goodClient.Ping(ctx).Result()
	if err != nil || pong != "PONG" {
		t.Fatalf("expected PONG over authenticated TLS Redis, got pong=%q err=%v", pong, err)
	}
}
