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
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tcp-pep-go/config"
	"tcp-pep-go/hf"
	"tcp-pep-go/internal/web"
	"tcp-pep-go/proxy"
)

// TestE2EHTMXMonitorDashboard verifies the embedded HTMX web dashboard over HTTPS + API key login
// against a real live ClientPEP <-> ServerPEP tunnel with active TCP sessions and HF-IP engine.
func TestE2EHTMXMonitorDashboard(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. Start local TCP echo server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer func() { _ = echoLn.Close() }()
	go func() {
		for {
			conn, aErr := echoLn.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}(conn)
		}
	}()

	// 2. Start Server-PEP & Client-PEP with HF engine enabled
	proxy.SetFallbackDst(echoLn.Addr().String())

	hfCfg := hf.DefaultConfig()
	hfCfg.Link.InitialBps = 0
	hfCfg.Coalesce.Enabled = false

	serverPEP := proxy.NewServerPEP(ctx, "127.0.0.1:0", 1200, 0, 5, 2, 60*time.Second)
	serverPEP.SetHFEngine(hf.NewEngine(hfCfg))
	if err := serverPEP.Start(); err != nil {
		t.Fatalf("ServerPEP.Start failed: %v", err)
	}
	defer serverPEP.Stop()
	serverUDPAddr := serverPEP.LocalAddr().String()

	tmpDir := t.TempDir()
	routesFile := filepath.Join(tmpDir, "routes.yaml")
	routesYAML := fmt.Sprintf("routes:\n  - original_dst: \"%s\"\n    server_pep: \"%s\"\n  - original_dst: \"10.99.0.0/24\"\n    server_pep: \"10.99.0.1:20000\"\n",
		echoLn.Addr().String(), serverUDPAddr)
	if err := os.WriteFile(routesFile, []byte(routesYAML), 0o600); err != nil {
		t.Fatalf("write routes.yaml: %v", err)
	}
	router, err := config.LoadConfig(routesFile)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}

	clientPEP := proxy.NewClientPEP(ctx, "127.0.0.1:0", router, 1200, 0, 5, 2, 60*time.Second)
	clientPEP.SetHFEngine(hf.NewEngine(hfCfg))
	if err := clientPEP.Start(); err != nil {
		t.Fatalf("ClientPEP.Start failed: %v", err)
	}
	defer clientPEP.Stop()

	// 3. Start hardened HTTPS monitoring server with API key auth (read + admin keys)
	const (
		readKey  = "e2e-htmx-read-key"
		adminKey = "e2e-htmx-admin-key"
	)
	auth, err := proxy.NewAPIKeyAuthenticator(proxy.APIKeyConfig{
		StaticKeys: []string{"read:" + readKey, "admin:" + adminKey},
	})
	if err != nil {
		t.Fatalf("NewAPIKeyAuthenticator: %v", err)
	}
	tlsMgr, err := proxy.NewTLSManager(proxy.TLSConfig{AutoSelfSigned: true})
	if err != nil {
		t.Fatalf("NewTLSManager: %v", err)
	}
	defer tlsMgr.Close()

	httpSrv := proxy.NewHTTPServer("127.0.0.1:0", "", "", clientPEP)
	httpSrv.SetTLSManager(tlsMgr)
	httpSrv.SetAuthenticator(auth)
	if err := httpSrv.Start(); err != nil {
		t.Fatalf("HTTPServer.Start failed: %v", err)
	}
	defer httpSrv.Stop()

	baseURL := "https://" + httpSrv.Addr()

	// 4. Open a live TCP session through ClientPEP -> ServerPEP and send payload
	tcpConn, err := net.DialTimeout("tcp", clientPEP.LocalAddr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial ClientPEP: %v", err)
	}
	defer func() { _ = tcpConn.Close() }()

	// Baseline sample before traffic
	httpSrv.SampleMonitorNow()
	time.Sleep(120 * time.Millisecond)

	payload := bytes.Repeat([]byte("HTMX-PEP-TELEMETRY-PAYLOAD-"), 512) // ~13.8 KiB
	if _, err := tcpConn.Write(payload); err != nil {
		t.Fatalf("write TCP payload: %v", err)
	}
	recv := make([]byte, len(payload))
	_ = tcpConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(tcpConn, recv); err != nil {
		t.Fatalf("read echoed TCP payload: %v", err)
	}
	if !bytes.Equal(payload, recv) {
		t.Fatalf("echoed payload mismatch")
	}

	// Capture live 1-second rate sample while session is still open
	httpSrv.SampleMonitorNow()

	newHTTPSClient := func(followRedirects bool) *http.Client {
		jar, _ := cookiejar.New(nil)
		c := &http.Client{
			Jar:     jar,
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: true, // #nosec G402 -- self-signed E2E test cert
				},
			},
		}
		if !followRedirects {
			c.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			}
		}
		return c
	}

	// 5. Unauthenticated GET /ui redirects to /ui/login
	noRedirClient := newHTTPSClient(false)
	resp, err := noRedirClient.Get(baseURL + "/ui")
	if err != nil {
		t.Fatalf("GET /ui unauthenticated failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/ui/login" {
		t.Fatalf("expected 303 redirect to /ui/login, got %d (%s)", resp.StatusCode, resp.Header.Get("Location"))
	}

	// 6. Embedded static assets are served without external CDN dependency
	assetClient := newHTTPSClient(true)
	for _, asset := range []string{"/ui/static/js/htmx.min.js", "/ui/static/css/dashboard.css"} {
		r, aErr := assetClient.Get(baseURL + asset)
		if aErr != nil {
			t.Fatalf("GET %s failed: %v", asset, aErr)
		}
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK || len(b) < 200 {
			t.Fatalf("expected 200 with embedded asset %s, got %d (%d bytes)", asset, r.StatusCode, len(b))
		}
	}

	// 7. Sign in via POST /ui/login with admin key and inspect full HTMX dashboard + partials
	browser := newHTTPSClient(true)
	loginResp, err := browser.PostForm(baseURL+"/ui/login", url.Values{"api_key": {adminKey}})
	if err != nil {
		t.Fatalf("POST /ui/login failed: %v", err)
	}
	dashBytes, _ := io.ReadAll(loginResp.Body)
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after login redirect to /ui, got %d", loginResp.StatusCode)
	}
	dashHTML := string(dashBytes)
	if !strings.Contains(dashHTML, "TCP-PEP-GO Live Monitor") || !strings.Contains(dashHTML, "hx-get=\"/ui/partials/overview\"") {
		t.Fatalf("dashboard HTML missing HTMX live monitor markup")
	}

	// Overview partial: 1s TX/RX traffic + SVG sparkline + active session
	ovResp, err := browser.Get(baseURL + "/ui/partials/overview")
	if err != nil {
		t.Fatalf("GET /ui/partials/overview failed: %v", err)
	}
	ovBytes, _ := io.ReadAll(ovResp.Body)
	_ = ovResp.Body.Close()
	if ovResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on overview partial, got %d", ovResp.StatusCode)
	}
	ovHTML := string(ovBytes)
	if !strings.Contains(ovHTML, "<polyline") || !strings.Contains(ovHTML, "HARQ Retransmissions") {
		t.Fatalf("overview partial missing SVG sparkline or retransmission telemetry")
	}

	// Peers partial: live Server-PEP UDP peer + standby configured route
	peersResp, err := browser.Get(baseURL + "/ui/partials/peers")
	if err != nil {
		t.Fatalf("GET /ui/partials/peers failed: %v", err)
	}
	peersBytes, _ := io.ReadAll(peersResp.Body)
	_ = peersResp.Body.Close()
	peersHTML := string(peersBytes)
	if !strings.Contains(peersHTML, serverUDPAddr) || !strings.Contains(peersHTML, "10.99.0.1:20000") || !strings.Contains(peersHTML, "STANDBY") {
		t.Fatalf("peers partial missing active Server-PEP (%s) or standby peer:\n%s", serverUDPAddr, peersHTML)
	}

	// Sessions partial: active stream #1 + search filter
	sessResp, err := browser.Get(baseURL + "/ui/partials/sessions?q=1")
	if err != nil {
		t.Fatalf("GET /ui/partials/sessions failed: %v", err)
	}
	sessBytes, _ := io.ReadAll(sessResp.Body)
	_ = sessResp.Body.Close()
	sessHTML := string(sessBytes)
	if !strings.Contains(sessHTML, "#1") || !strings.Contains(sessHTML, serverUDPAddr) {
		t.Fatalf("sessions partial missing stream #1 or peer addr %s:\n%s", serverUDPAddr, sessHTML)
	}

	// HF link control action via HTMX form (Admin succeeds)
	actResp, err := browser.PostForm(baseURL+"/ui/actions/link", url.Values{
		"effective_bps": {"2400"},
		"ale_state":     {"linked"},
		"ale_channel":   {"CH-07"},
	})
	if err != nil {
		t.Fatalf("POST /ui/actions/link failed: %v", err)
	}
	actBytes, _ := io.ReadAll(actResp.Body)
	_ = actResp.Body.Close()
	if actResp.StatusCode != http.StatusOK || !strings.Contains(string(actBytes), "CH-07") || !strings.Contains(string(actBytes), "2400 bps") {
		t.Fatalf("expected admin HTMX link update to succeed with 2400 bps / CH-07, got %d:\n%s", actResp.StatusCode, string(actBytes))
	}

	// JSON /api/monitor endpoint with read-only Bearer key returns full DashboardSnapshot
	apiReq, _ := http.NewRequest(http.MethodGet, baseURL+"/api/monitor", nil)
	apiReq.Header.Set("Authorization", "Bearer "+readKey)
	apiResp, err := newHTTPSClient(true).Do(apiReq)
	if err != nil {
		t.Fatalf("GET /api/monitor failed: %v", err)
	}
	defer func() { _ = apiResp.Body.Close() }()
	if apiResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/monitor, got %d", apiResp.StatusCode)
	}
	var snap web.DashboardSnapshot
	if err := json.NewDecoder(apiResp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode /api/monitor JSON: %v", err)
	}
	if snap.Summary.ActiveSessions != 1 || snap.Summary.TxBytesPerSec <= 0 || snap.Summary.RxBytesPerSec <= 0 {
		t.Fatalf("expected 1 active session with positive 1s TX/RX rates in /api/monitor, got %+v", snap.Summary)
	}
	if snap.Summary.ConnectedPeers != 1 {
		t.Fatalf("expected 1 connected peer in /api/monitor, got %d", snap.Summary.ConnectedPeers)
	}

	// Verify read-only key cannot POST /ui/actions/link (403)
	readBrowser := newHTTPSClient(true)
	rLogin, err := readBrowser.PostForm(baseURL+"/ui/login", url.Values{"api_key": {readKey}})
	if err != nil {
		t.Fatalf("read login failed: %v", err)
	}
	_ = rLogin.Body.Close()
	rAct, err := readBrowser.PostForm(baseURL+"/ui/actions/link", url.Values{"effective_bps": {"1200"}})
	if err != nil {
		t.Fatalf("read POST /ui/actions/link failed: %v", err)
	}
	_ = rAct.Body.Close()
	if rAct.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for read-only browser session on /ui/actions/link, got %d", rAct.StatusCode)
	}

	t.Logf("[PASS] E2E HTMX Monitor Dashboard: 1s TX=%.1f B/s RX=%.1f B/s, peers=%d, sessions=%d, auth/RBAC verified",
		snap.Summary.TxBytesPerSec, snap.Summary.RxBytesPerSec, snap.Summary.ConnectedPeers, snap.Summary.ActiveSessions)
}
