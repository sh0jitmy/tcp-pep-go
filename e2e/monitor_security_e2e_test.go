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

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"tcp-pep-go/config"
	"tcp-pep-go/hf"
	"tcp-pep-go/proxy"

	"github.com/redis/go-redis/v9"
)

func certSHA256Fingerprint(raw []byte) string {
	sum := sha256.Sum256(raw)
	hexStr := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b strings.Builder
	for i := 0; i < len(hexStr); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(hexStr[i : i+2])
	}
	return b.String()
}

func reserveLoopbackPort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// TestE2E_MonitorSecurity_HTTPSAndRedis verifies end-to-end ClientPEP <-> ServerPEP
// live traffic alongside hardened HTTPS + API Key monitoring, zero-downtime key/cert rotation,
// and authenticated TLS Redis monitoring.
func TestE2E_MonitorSecurity_HTTPSAndRedis(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Start Target Echo TCP Server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to start echo server: %v", err)
	}
	defer func() { _ = echoLn.Close() }()
	echoAddr := echoLn.Addr().String()

	go func() {
		for {
			conn, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()
	proxy.SetFallbackDst(echoAddr)

	// 2. Start Server-PEP & Client-PEP with HF Engine enabled
	hfCfg := hf.DefaultConfig()
	hfCfg.Link.InitialBps = 0
	hfCfg.Coalesce.Enabled = false

	serverEng := hf.NewEngine(hfCfg)
	serverPEP := proxy.NewServerPEP(ctx, "127.0.0.1:0", 1200, 0, 1, 0, 10*time.Second)
	serverPEP.SetHFEngine(serverEng)
	if err := serverPEP.Start(); err != nil {
		t.Fatalf("Server-PEP start failed: %v", err)
	}
	defer serverPEP.Stop()

	routesFile := filepath.Join(t.TempDir(), "routes.yaml")
	routesYAML := fmt.Sprintf("routes:\n  - original_dst: %q\n    server_pep: %q\n",
		echoAddr, serverPEP.LocalAddr().String())
	if err := os.WriteFile(routesFile, []byte(routesYAML), 0o600); err != nil {
		t.Fatalf("write routes failed: %v", err)
	}
	router, err := config.LoadConfig(routesFile)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}

	clientEng := hf.NewEngine(hfCfg)
	clientPEP := proxy.NewClientPEP(ctx, "127.0.0.1:0", router, 1200, 0, 1, 0, 10*time.Second)
	clientPEP.SetHFEngine(clientEng)
	if err := clientPEP.Start(); err != nil {
		t.Fatalf("Client-PEP start failed: %v", err)
	}
	defer clientPEP.Stop()

	// 3. Configure external hot-reloadable TLS certs (Cert A -> Cert B) & multi-key auth file
	secDir := t.TempDir()
	certDirA := filepath.Join(secDir, "certA")
	certDirB := filepath.Join(secDir, "certB")
	genA, err := proxy.NewTLSManager(proxy.TLSConfig{AutoSelfSigned: true, AutoDir: certDirA})
	if err != nil {
		t.Fatalf("generate cert A failed: %v", err)
	}
	fpA := genA.FingerprintSHA256()
	genA.Close()

	genB, err := proxy.NewTLSManager(proxy.TLSConfig{AutoSelfSigned: true, AutoDir: certDirB})
	if err != nil {
		t.Fatalf("generate cert B failed: %v", err)
	}
	fpB := genB.FingerprintSHA256()
	genB.Close()

	liveCert := filepath.Join(secDir, "live.crt")
	liveKey := filepath.Join(secDir, "live.key")
	copyFile := func(src, dst string) {
		t.Helper()
		// #nosec G304 -- test helper copying within t.TempDir()
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("read %s failed: %v", src, err)
		}
		// #nosec G703 -- test helper writing within t.TempDir()
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			t.Fatalf("write %s failed: %v", dst, err)
		}
	}
	copyFile(filepath.Join(certDirA, "monitor.crt"), liveCert)
	copyFile(filepath.Join(certDirA, "monitor.key"), liveKey)

	tlsMgr, err := proxy.NewTLSManager(proxy.TLSConfig{CertFile: liveCert, KeyFile: liveKey})
	if err != nil {
		t.Fatalf("NewTLSManager(live) failed: %v", err)
	}
	defer tlsMgr.Close()

	const (
		readKey   = "e2e-read-only-key"
		adminKey1 = "e2e-admin-key-v1"
		adminKey2 = "e2e-admin-key-v2"
	)
	keyFile := filepath.Join(secDir, "api.keys")
	if err := os.WriteFile(keyFile, []byte("read:"+readKey+"\nadmin:"+adminKey1+"\n"), 0o600); err != nil {
		t.Fatalf("write keyFile failed: %v", err)
	}
	auth, err := proxy.NewAPIKeyAuthenticator(proxy.APIKeyConfig{KeyFile: keyFile})
	if err != nil {
		t.Fatalf("NewAPIKeyAuthenticator failed: %v", err)
	}

	httpSrv := proxy.NewHTTPServer("127.0.0.1:0", "", "", clientPEP)
	httpSrv.SetTLSManager(tlsMgr)
	httpSrv.SetAuthenticator(auth)
	if err := httpSrv.Start(); err != nil {
		t.Fatalf("HTTPServer.Start failed: %v", err)
	}
	defer httpSrv.Stop()

	redisSrv := proxy.NewRedisServer("127.0.0.1:0", clientPEP)
	redisSrv.SetTLSManager(tlsMgr)
	redisSrv.SetAuthenticator(auth)
	if err := redisSrv.Start(); err != nil {
		t.Fatalf("RedisServer.Start failed: %v", err)
	}
	defer redisSrv.Stop()

	// 4. Establish live TCP session through Client-PEP -> Server-PEP -> Echo
	tcpConn, err := net.Dial("tcp", clientPEP.LocalAddr().String())
	if err != nil {
		t.Fatalf("TCP dial to Client-PEP failed: %v", err)
	}
	defer func() { _ = tcpConn.Close() }()

	sendAndVerifyEcho := func(msg string) {
		t.Helper()
		if _, err := tcpConn.Write([]byte(msg)); err != nil {
			t.Fatalf("TCP write failed: %v", err)
		}
		reply := make([]byte, len(msg))
		_ = tcpConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(tcpConn, reply); err != nil {
			t.Fatalf("TCP read failed: %v", err)
		}
		if string(reply) != msg {
			t.Fatalf("echo mismatch: got %q, want %q", reply, msg)
		}
	}
	sendAndVerifyEcho("E2E-SECURED-MONITOR-SESSION-TRAFFIC-001")

	baseHTTPS := "https://" + httpSrv.Addr()
	newHTTPSClient := func() *http.Client {
		return &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DisableKeepAlives: true, // force fresh TLS handshake so cert rotation is observed immediately
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: true, //nolint:gosec // self-signed E2E test cert
				},
			},
		}
	}

	doHTTPS := func(method, path, headerName, headerVal, body string) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, baseHTTPS+path, strings.NewReader(body))
		if err != nil {
			t.Fatalf("NewRequest failed: %v", err)
		}
		if headerName != "" {
			req.Header.Set(headerName, headerVal)
		}
		resp, err := newHTTPSClient().Do(req)
		if err != nil {
			t.Fatalf("HTTPS %s %s failed: %v", method, path, err)
		}
		data, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, data
	}

	// 5. Verify unauthenticated & query-param auth requests are rejected (401)
	resp, _ := doHTTPS(http.MethodGet, "/stats", "", "", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without credentials, got %d", resp.StatusCode)
	}
	resp, _ = doHTTPS(http.MethodGet, "/stats?api_key="+adminKey1, "", "", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when API key passed in URL query string, got %d", resp.StatusCode)
	}

	// Plain HTTP against HTTPS port must not return 200
	plainClient := &http.Client{Timeout: 2 * time.Second}
	if plainResp, pErr := plainClient.Get("http://" + httpSrv.Addr() + "/stats"); pErr == nil {
		_ = plainResp.Body.Close()
		if plainResp.StatusCode == http.StatusOK {
			t.Fatalf("expected plain HTTP request to HTTPS monitor to fail")
		}
	}

	// 6. Verify read-only key retrieves live stats & HF metrics over Cert A, but cannot POST /link
	resp, body := doHTTPS(http.MethodGet, "/stats", "X-API-Key", readKey, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /stats with read key, got %d", resp.StatusCode)
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatalf("expected TLS peer certificate")
	}
	if rsaPub, ok := resp.TLS.PeerCertificates[0].PublicKey.(*rsa.PublicKey); !ok || rsaPub.N.BitLen() < 3072 {
		t.Fatalf("expected RSA >= 3072-bit peer certificate, got %T", resp.TLS.PeerCertificates[0].PublicKey)
	}
	if gotFP := certSHA256Fingerprint(resp.TLS.PeerCertificates[0].Raw); gotFP != fpA {
		t.Fatalf("expected Cert A fingerprint %s, got %s", fpA, gotFP)
	}
	var stats map[uint16]proxy.SessionStats
	if err := json.Unmarshal(body, &stats); err != nil {
		t.Fatalf("unmarshal /stats failed: %v", err)
	}
	if s1, ok := stats[1]; !ok || s1.TxBytes == 0 {
		t.Fatalf("expected live session 1 with tx_bytes > 0, got %+v", stats)
	}

	resp, body = doHTTPS(http.MethodGet, "/metrics/hf", "X-API-Key", readKey, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /metrics/hf with read key, got %d", resp.StatusCode)
	}
	var hfSnap hf.MetricsSnapshot
	if err := json.Unmarshal(body, &hfSnap); err != nil {
		t.Fatalf("unmarshal /metrics/hf failed: %v", err)
	}
	if hfSnap.InputBytes == 0 || hfSnap.HFTxBytes == 0 {
		t.Fatalf("expected live HF metrics > 0, got in=%d tx=%d", hfSnap.InputBytes, hfSnap.HFTxBytes)
	}

	resp, _ = doHTTPS(http.MethodPost, "/link", "Authorization", "Bearer "+readKey, `{"effective_bps":2400}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on POST /link with read-only key, got %d", resp.StatusCode)
	}

	// 7. Admin key updates live HF link rate via POST /link
	resp, body = doHTTPS(http.MethodPost, "/link", "Authorization", "Bearer "+adminKey1, `{"effective_bps":2400,"modulation":"STANAG-4539-2400"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on POST /link with admin key, got %d", resp.StatusCode)
	}
	var linkSt hf.LinkState
	if err := json.Unmarshal(body, &linkSt); err != nil || linkSt.EffectiveBps != 2400 {
		t.Fatalf("expected live link rate updated to 2400 bps, got %+v (err=%v)", linkSt, err)
	}

	// 8. Zero-downtime overlapping API key rotation + TLS certificate hot-reload while PEP traffic flows!
	time.Sleep(15 * time.Millisecond)
	if err := os.WriteFile(keyFile, []byte("read:"+readKey+"\nadmin:"+adminKey1+"\nadmin:"+adminKey2+"\n"), 0o600); err != nil {
		t.Fatalf("write overlap keys failed: %v", err)
	}
	copyFile(filepath.Join(certDirB, "monitor.crt"), liveCert)
	copyFile(filepath.Join(certDirB, "monitor.key"), liveKey)
	if err := httpSrv.ReloadSecurity(); err != nil {
		t.Fatalf("ReloadSecurity failed: %v", err)
	}

	// Both adminKey1 and adminKey2 work AND new TLS connections immediately serve Cert B!
	for _, k := range []string{adminKey1, adminKey2} {
		r, _ := doHTTPS(http.MethodGet, "/link", "Authorization", "Bearer "+k, "")
		if r.StatusCode != http.StatusOK {
			t.Fatalf("expected overlapping key %s to succeed, got %d", k, r.StatusCode)
		}
		if gotFP := certSHA256Fingerprint(r.TLS.PeerCertificates[0].Raw); gotFP != fpB {
			t.Fatalf("expected hot-reloaded Cert B fingerprint %s, got %s", fpB, gotFP)
		}
	}

	// Complete rotation by removing adminKey1
	if err := os.WriteFile(keyFile, []byte("read:"+readKey+"\nadmin:"+adminKey2+"\n"), 0o600); err != nil {
		t.Fatalf("write final keys failed: %v", err)
	}
	if err := httpSrv.ReloadSecurity(); err != nil {
		t.Fatalf("ReloadSecurity(2) failed: %v", err)
	}
	if r, _ := doHTTPS(http.MethodGet, "/stats", "Authorization", "Bearer "+adminKey1, ""); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected retired adminKey1 to return 401, got %d", r.StatusCode)
	}
	if r, _ := doHTTPS(http.MethodGet, "/stats", "Authorization", "Bearer "+adminKey2, ""); r.StatusCode != http.StatusOK {
		t.Fatalf("expected active adminKey2 to return 200, got %d", r.StatusCode)
	}

	// Verify live PEP TCP stream remained completely uninterrupted across cert + key rotation!
	sendAndVerifyEcho("E2E-POST-ROTATION-UNINTERRUPTED-TRAFFIC-002")

	// 9. Verify live authenticated TLS Redis monitoring
	redisTLS := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, //nolint:gosec // self-signed E2E test cert
	}
	unauthRDB := redis.NewClient(&redis.Options{Addr: redisSrv.Addr(), TLSConfig: redisTLS})
	defer func() { _ = unauthRDB.Close() }()
	if _, err := unauthRDB.SMembers(ctx, "tcp-pep:active_streams").Result(); err == nil || !strings.Contains(err.Error(), "NOAUTH") {
		t.Fatalf("expected NOAUTH on unauthenticated Redis SMEMBERS, got %v", err)
	}

	authRDB := redis.NewClient(&redis.Options{Addr: redisSrv.Addr(), Password: readKey, TLSConfig: redisTLS})
	defer func() { _ = authRDB.Close() }()
	streams, err := authRDB.SMembers(ctx, "tcp-pep:active_streams").Result()
	if err != nil || len(streams) != 1 || streams[0] != "1" {
		t.Fatalf("expected Redis active_streams=[1], got %v (err=%v)", streams, err)
	}
	sessHash, err := authRDB.HGetAll(ctx, "tcp-pep:session:1").Result()
	if err != nil {
		t.Fatalf("Redis HGETALL session:1 failed: %v", err)
	}
	if txB, _ := strconv.ParseUint(sessHash["tx_bytes"], 10, 64); txB == 0 {
		t.Fatalf("expected Redis session:1 tx_bytes > 0, got %+v", sessHash)
	}
	hfHash, err := authRDB.HGetAll(ctx, "tcp-pep:hf_metrics").Result()
	if err != nil || hfHash["input_bytes"] == "" || hfHash["input_bytes"] == "0" {
		t.Fatalf("expected live Redis hf_metrics, got %+v (err=%v)", hfHash, err)
	}

	t.Logf("[PASS] E2E Monitor Security: HTTPS+Auth+Scopes+ZeroDowntimeCertAndKeyRotation+RedisTLSAuth verified with live PEP traffic")
}

// TestE2E_DaemonCLI_FailClosedAndSIGHUP compiles and runs the real tcp-pep-daemon binary to verify:
// 1. Fail-closed startup rejection when binding non-loopback monitor ports without TLS+Auth
// 2. First-boot auto-TLS persistence & auto-generated 0600 API key file
// 3. Live SIGHUP zero-downtime API key rotation and graceful SIGTERM shutdown
func TestE2E_DaemonCLI_FailClosedAndSIGHUP(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "tcp-pep-daemon-e2e")
	// #nosec G204 -- building local test binary into t.TempDir()
	buildCmd := exec.Command("go", "build", "-o", binPath, "../cmd/main.go")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build tcp-pep-daemon binary: %v\n%s", err, string(out))
	}

	// Subtest 1: Fail-closed when exposing HTTP monitor on 0.0.0.0 without API key
	t.Run("FailClosedNonLoopbackHTTP", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// #nosec G204 -- executing freshly built local test binary
		cmd := exec.CommandContext(ctx, binPath,
			"-mode", "server",
			"-listen", "127.0.0.1:0",
			"-http-addr", "0.0.0.0:0",
			"-redis-addr", "",
		)
		cmd.Env = filterOutEnv(os.Environ(), "TCP_PEP_API_KEY", "TCP_PEP_API_KEYS")
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected daemon to refuse non-loopback HTTP without API key, but it exited 0:\n%s", string(out))
		}
		if !strings.Contains(string(out), "refusing to expose HTTP monitor on non-loopback address") {
			t.Fatalf("unexpected error output:\n%s", string(out))
		}
	})

	// Subtest 2: Fail-closed when exposing Redis monitor on 0.0.0.0 without -redis-tls + API key
	t.Run("FailClosedNonLoopbackRedis", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// #nosec G204 -- executing freshly built local test binary
		cmd := exec.CommandContext(ctx, binPath,
			"-mode", "server",
			"-listen", "127.0.0.1:0",
			"-http-addr", "",
			"-redis-addr", "0.0.0.0:0",
		)
		cmd.Env = filterOutEnv(os.Environ(), "TCP_PEP_API_KEY", "TCP_PEP_API_KEYS")
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected daemon to refuse non-loopback Redis without TLS+auth, but it exited 0:\n%s", string(out))
		}
		if !strings.Contains(string(out), "refusing to expose Redis monitor on non-loopback address") {
			t.Fatalf("unexpected error output:\n%s", string(out))
		}
	})

	// Subtest 3: Full live daemon auto-init (TLS + API key file) + HTTPS query + SIGHUP key rotation
	t.Run("LiveDaemonAutoInitAndSIGHUPRotation", func(t *testing.T) {
		workDir := t.TempDir()
		tlsDir := filepath.Join(workDir, "tls")
		keyFile := filepath.Join(workDir, "api.keys")
		httpAddr := reserveLoopbackPort(t)

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		var logBuf bytes.Buffer
		// #nosec G204 -- executing freshly built local test binary
		cmd := exec.CommandContext(ctx, binPath,
			"-mode", "server",
			"-listen", "127.0.0.1:0",
			"-http-addr", httpAddr,
			"-redis-addr", "",
			"-http-tls-dir", tlsDir,
			"-api-key-file", keyFile,
			"-hf-enable",
		)
		cmd.Env = filterOutEnv(os.Environ(), "TCP_PEP_API_KEY", "TCP_PEP_API_KEYS")
		cmd.Stdout = &logBuf
		cmd.Stderr = &logBuf

		if err := cmd.Start(); err != nil {
			t.Fatalf("failed to start daemon: %v", err)
		}
		defer func() {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(syscall.SIGTERM)
			}
			_ = cmd.Wait()
		}()

		// Wait for auto-generated API key file and TLS cert/key pair to appear
		deadline := time.Now().Add(5 * time.Second)
		var autoKey string
		for time.Now().Before(deadline) {
			if k := parseFirstKeyFromFile(keyFile); k != "" {
				if _, err := os.Stat(filepath.Join(tlsDir, "monitor.crt")); err == nil {
					if _, err := os.Stat(filepath.Join(tlsDir, "monitor.key")); err == nil {
						autoKey = k
						break
					}
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		if autoKey == "" {
			t.Fatalf("timed out waiting for auto-generated key/cert; daemon logs:\n%s", logBuf.String())
		}

		// Verify strict 0600 permissions on auto-generated files
		for _, p := range []string{keyFile, filepath.Join(tlsDir, "monitor.key")} {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatalf("stat %s failed: %v", p, err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Errorf("expected 0600 permissions on %s, got %o", p, info.Mode().Perm())
			}
		}

		client := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: true, //nolint:gosec // self-signed test cert
				},
			},
		}

		query := func(token string) int {
			t.Helper()
			req, err := http.NewRequest(http.MethodGet, "https://"+httpAddr+"/metrics/hf", nil)
			if err != nil {
				t.Fatalf("NewRequest failed: %v", err)
			}
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			var resp *http.Response
			for i := 0; i < 15; i++ {
				resp, err = client.Do(req)
				if err == nil {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if err != nil {
				t.Fatalf("HTTPS request failed: %v\ndaemon logs:\n%s", err, logBuf.String())
			}
			_ = resp.Body.Close()
			return resp.StatusCode
		}

		// 1. No key -> 401, Auto-generated key -> 200
		if st := query(""); st != http.StatusUnauthorized {
			t.Fatalf("expected 401 without key, got %d", st)
		}
		if st := query(autoKey); st != http.StatusOK {
			t.Fatalf("expected 200 with auto-generated key, got %d", st)
		}

		// 2. Zero-downtime SIGHUP key rotation: append rotatedKey -> both work -> retire autoKey
		const rotatedKey = "rotated-onprem-key-2026"
		if err := os.WriteFile(keyFile, []byte("admin:"+autoKey+"\nadmin:"+rotatedKey+"\n"), 0o600); err != nil {
			t.Fatalf("update keyFile failed: %v", err)
		}
		if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatalf("send SIGHUP failed: %v", err)
		}
		time.Sleep(100 * time.Millisecond)

		if st := query(autoKey); st != http.StatusOK {
			t.Fatalf("expected old key still valid during overlap, got %d", st)
		}
		if st := query(rotatedKey); st != http.StatusOK {
			t.Fatalf("expected new key valid after SIGHUP, got %d", st)
		}

		if err := os.WriteFile(keyFile, []byte("admin:"+rotatedKey+"\n"), 0o600); err != nil {
			t.Fatalf("retire old key failed: %v", err)
		}
		if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatalf("send SIGHUP(2) failed: %v", err)
		}
		time.Sleep(100 * time.Millisecond)

		if st := query(autoKey); st != http.StatusUnauthorized {
			t.Fatalf("expected retired key to return 401 after SIGHUP, got %d", st)
		}
		if st := query(rotatedKey); st != http.StatusOK {
			t.Fatalf("expected rotated key to remain 200, got %d", st)
		}

		// 3. Graceful SIGTERM shutdown
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatalf("send SIGTERM failed: %v", err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("expected clean exit on SIGTERM, got %v\nlogs:\n%s", err, logBuf.String())
		}
		cmd.Process = nil
		t.Logf("[PASS] Live daemon CLI E2E: auto-TLS + auto-API-key (0600) + SIGHUP zero-downtime key rotation + graceful SIGTERM verified")
	})

	// Subtest 4: Live daemon OTel OTLP/HTTP export + protected pprof + rotatable JSON/audit log file + SIGHUP reopen
	t.Run("LiveDaemonOTelPprofAndLogRotation", func(t *testing.T) {
		var otlpTraces atomic.Int64
		var otlpMetrics atomic.Int64
		collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			_ = r.Body.Close()
			if len(body) > 0 {
				switch r.URL.Path {
				case "/v1/traces":
					otlpTraces.Add(1)
				case "/v1/metrics":
					otlpMetrics.Add(1)
				}
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer collector.Close()

		workDir := t.TempDir()
		tlsDir := filepath.Join(workDir, "tls")
		keyFile := filepath.Join(workDir, "api.keys")
		logFile := filepath.Join(workDir, "logs", "pep.log")
		httpAddr := reserveLoopbackPort(t)

		const (
			readKey  = "e2e-o11y-read-key"
			adminKey = "e2e-o11y-admin-key"
		)
		if err := os.WriteFile(keyFile, []byte("read:"+readKey+"\nadmin:"+adminKey+"\n"), 0o600); err != nil {
			t.Fatalf("write keyFile failed: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		// #nosec G204 -- executing freshly built local test binary
		cmd := exec.CommandContext(ctx, binPath,
			"-mode", "server",
			"-listen", "127.0.0.1:0",
			"-http-addr", httpAddr,
			"-redis-addr", "",
			"-http-tls-dir", tlsDir,
			"-api-key-file", keyFile,
			"-hf-enable",
			"-pprof-enable",
			"-log-file", logFile,
			"-log-format", "json",
			"-log-level", "debug",
			"-otel-endpoint", collector.URL,
			"-otel-insecure",
			"-otel-export-interval", "200ms",
		)
		cmd.Env = filterOutEnv(os.Environ(), "TCP_PEP_API_KEY", "TCP_PEP_API_KEYS", "OTEL_EXPORTER_OTLP_ENDPOINT")
		if err := cmd.Start(); err != nil {
			t.Fatalf("failed to start daemon: %v", err)
		}
		defer func() {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(syscall.SIGTERM)
			}
			_ = cmd.Wait()
		}()

		client := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: true, //nolint:gosec // self-signed test cert
				},
			},
		}

		const incomingTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
		traceparent := "00-" + incomingTraceID + "-00f067aa0ba902b7-01"

		doReq := func(path, token string) (*http.Response, []byte) {
			t.Helper()
			req, err := http.NewRequest(http.MethodGet, "https://"+httpAddr+path, nil)
			if err != nil {
				t.Fatalf("NewRequest failed: %v", err)
			}
			req.Header.Set("traceparent", traceparent)
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			var resp *http.Response
			for i := 0; i < 20; i++ {
				resp, err = client.Do(req)
				if err == nil {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if err != nil {
				t.Fatalf("HTTPS GET %s failed: %v", path, err)
			}
			data, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return resp, data
		}

		// 1. /healthz propagates W3C traceparent -> X-Trace-ID and reports otel_otlp=true
		resp, body := doReq("/healthz", readKey)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on /healthz, got %d", resp.StatusCode)
		}
		if gotTID := resp.Header.Get("X-Trace-ID"); gotTID != incomingTraceID {
			t.Errorf("expected X-Trace-ID=%s from traceparent, got %q", incomingTraceID, gotTID)
		}
		if !strings.Contains(string(body), `"otel_otlp":true`) {
			t.Errorf("expected otel_otlp:true in /healthz, got %s", string(body))
		}

		// 2. /debug/pprof/ requires RoleAdmin (403 for read key, 200 for admin key)
		resp, _ = doReq("/debug/pprof/", readKey)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 on /debug/pprof/ for read key, got %d", resp.StatusCode)
		}
		resp, _ = doReq("/debug/pprof/", adminKey)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on /debug/pprof/ for admin key, got %d", resp.StatusCode)
		}

		// 3. External logrotate simulation: rename pep.log -> send SIGHUP -> verify new pep.log created
		rotatedExternal := logFile + ".external-rotated"
		if err := os.Rename(logFile, rotatedExternal); err != nil {
			t.Fatalf("rename logFile failed: %v", err)
		}
		if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatalf("send SIGHUP failed: %v", err)
		}
		time.Sleep(150 * time.Millisecond)

		// Trigger an audit log in the reopened file (unauthorized access)
		resp, _ = doReq("/stats", "wrong-key")
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 with wrong key, got %d", resp.StatusCode)
		}

		// Verify OTLP collector received both traces and metrics (wait briefly for periodic export + shutdown flush)
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatalf("send SIGTERM failed: %v", err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("expected clean SIGTERM exit, got %v", err)
		}
		cmd.Process = nil

		if otlpTraces.Load() == 0 || otlpMetrics.Load() == 0 {
			t.Errorf("expected mock OTLP collector to receive traces & metrics, got traces=%d metrics=%d",
				otlpTraces.Load(), otlpMetrics.Load())
		}

		// Verify rotated log contains W3C trace_id correlation & audit log in reopened file
		// #nosec G304 -- path inside t.TempDir()
		reopenedRaw, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatalf("expected reopened log file %s to exist after SIGHUP: %v", logFile, err)
		}
		reopenedStr := string(reopenedRaw)
		if !strings.Contains(reopenedStr, `"log_type":"audit"`) || !strings.Contains(reopenedStr, incomingTraceID) {
			t.Errorf("expected reopened log to contain audit log and correlated trace_id=%s; got:\n%s",
				incomingTraceID, reopenedStr)
		}

		t.Logf("[PASS] Live daemon O11y E2E: OTLP traces=%d metrics=%d, traceparent->slog correlation, admin-only pprof, and SIGHUP log reopen verified",
			otlpTraces.Load(), otlpMetrics.Load())
	})
}

func filterOutEnv(env []string, keys ...string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		skip := false
		for _, k := range keys {
			if strings.HasPrefix(kv, k+"=") {
				skip = true
				break
			}
		}
		if !skip {
			out = append(out, kv)
		}
	}
	return out
}

func parseFirstKeyFromFile(path string) string {
	//nolint:gosec
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "admin:")
		line = strings.TrimPrefix(line, "read:")
		return strings.TrimSpace(line)
	}
	return ""
}
