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

package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tcp-pep-go/hf"
)

type mockProvider struct {
	snap       DashboardSnapshot
	lastUpdate *LinkUpdateRequest
}

func (m *mockProvider) Snapshot() DashboardSnapshot {
	return m.snap
}

func (m *mockProvider) UpdateLink(req LinkUpdateRequest) (*hf.LinkState, error) {
	m.lastUpdate = &req
	if m.snap.HF != nil {
		if req.EffectiveBps != nil {
			m.snap.HF.Link.EffectiveBps = *req.EffectiveBps
		}
		if req.ALEState != nil {
			m.snap.HF.Link.ALEState = *req.ALEState
		}
		if req.ALEChannel != "" {
			m.snap.HF.Link.ALEChannel = req.ALEChannel
		}
		st := m.snap.HF.Link
		return &st, nil
	}
	return &hf.LinkState{}, nil
}

type mockAuth struct {
	enabled  bool
	readKey  string
	adminKey string
	failures int
	limited  bool
}

func (a *mockAuth) Enabled() bool                { return a.enabled }
func (a *mockAuth) CheckRateLimit(_ string) bool { return a.limited }
func (a *mockAuth) RecordFailure(_ string)       { a.failures++ }
func (a *mockAuth) AuthenticateKey(k string) (bool, bool) {
	if k == a.adminKey {
		return true, true
	}
	if k == a.readKey {
		return false, true
	}
	return false, false
}
func (a *mockAuth) AuthenticateRequestHeader(r *http.Request) (bool, bool) {
	k := r.Header.Get("X-API-Key")
	return a.AuthenticateKey(k)
}

func sampleSnapshot() DashboardSnapshot {
	now := time.Now()
	return DashboardSnapshot{
		CollectedAt:   now,
		UptimeSeconds: 3725,
		TLSEnabled:    true,
		AuthEnabled:   true,
		OTelEnabled:   true,
		Nodes: []NodeView{
			{
				Mode:         "client",
				ListenAddr:   ":10080",
				UDPAddr:      "127.0.0.1:41234",
				MTU:          1200,
				BandwidthBps: 128000,
				FECK:         5,
				FECM:         2,
				HFEnabled:    true,
			},
		},
		Summary: TrafficSummary{
			ActiveSessions:    2,
			ConnectedPeers:    1,
			ConfiguredPeers:   2,
			TxBytesTotal:      204800,
			RxBytesTotal:      102400,
			TxPacketsTotal:    200,
			RxPacketsTotal:    150,
			RetransTotal:      6,
			TxBytesPerSec:     12800,
			RxBytesPerSec:     6400,
			TxBps:             102400,
			RxBps:             51200,
			TxPacketsPerSec:   12.5,
			RxPacketsPerSec:   8.0,
			RetransPerSec:     1.5,
			RetransRatioPct:   3.0,
			PeakTxBytesPerSec: 16000,
			PeakRxBytesPerSec: 8000,
			AvgCurM:           1.0,
			MaxCurM:           2,
			MaxFECM:           2,
			TotalLosses:       1,
			HealthStatus:      "ADAPTING",
		},
		Runtime: RuntimeStats{
			Goroutines:     24,
			HeapAllocBytes: 8 * 1024 * 1024,
		},
		Peers: []PeerConnection{
			{
				PeerAddr:         "10.0.0.2:20000",
				Direction:        "Client → Server",
				Status:           "DEGRADED",
				ActiveSessions:   2,
				ConfiguredRoutes: []string{"192.168.1.100:80"},
				TxBytesPerSec:    12800,
				RxBytesPerSec:    6400,
				TxBytesTotal:     204800,
				RxBytesTotal:     102400,
				RetransTotal:     6,
				RetransPerSec:    1.5,
				RetransRatioPct:  3.0,
				MaxCurM:          2,
				MaxFECM:          2,
				IdleAge:          "now",
			},
			{
				PeerAddr:         "10.0.0.3:20000",
				Direction:        "Client → Server",
				Status:           "STANDBY",
				ConfiguredRoutes: []string{"172.16.0.0/16"},
			},
		},
		Sessions: []SessionView{
			{
				StreamID:          1,
				Mode:              "client",
				State:             "ACTIVE",
				TargetAddr:        "192.168.1.100:80",
				PeerPEPAddr:       "10.0.0.2:20000",
				CurM:              2,
				FECK:              5,
				FECM:              2,
				TxBytes:           150000,
				RxBytes:           80000,
				TxPackets:         150,
				RxPackets:         100,
				Losses:            1,
				TxRetransmissions: 6,
				ConsecutiveOk:     3,
				LastActive:        now.Format(time.RFC3339),
				IdleAge:           "now",
				TxBytesPerSec:     10000,
				RxBytesPerSec:     5000,
				RetransPerSec:     1.5,
				RetransRatioPct:   4.0,
			},
			{
				StreamID:      42,
				Mode:          "client",
				State:         "ACTIVE",
				TargetAddr:    "192.168.1.200:443",
				PeerPEPAddr:   "10.0.0.2:20000",
				CurM:          0,
				FECK:          5,
				FECM:          2,
				TxBytes:       54800,
				RxBytes:       22400,
				TxPackets:     50,
				RxPackets:     50,
				ConsecutiveOk: 18,
				LastActive:    now.Format(time.RFC3339),
				IdleAge:       "1s ago",
				TxBytesPerSec: 2800,
				RxBytesPerSec: 1400,
			},
		},
		History: []TrafficPoint{
			{Timestamp: now.Add(-2 * time.Second), TxBytesPerSec: 8000, RxBytesPerSec: 4000, RetransPerSec: 0},
			{Timestamp: now.Add(-1 * time.Second), TxBytesPerSec: 16000, RxBytesPerSec: 8000, RetransPerSec: 2},
			{Timestamp: now, TxBytesPerSec: 12800, RxBytesPerSec: 6400, RetransPerSec: 1.5},
		},
		HF: &HFStatus{
			Metrics: hf.MetricsSnapshot{
				InputBytes:                200000,
				HFTxBytes:                 90000,
				CoalescedInputPackets:     120,
				CoalescedOutputFrames:     40,
				CompressionApplied:        35,
				CompressionSkippedLowGain: 5,
				DeltaApplied:              12,
				CacheHits:                 4,
				CacheSavedBytes:           12000,
			},
			Link: hf.LinkState{
				EffectiveBps: 4800,
				Modulation:   "STANAG-4539",
				SNR:          11.5,
				ARQState:     hf.ARQIdle,
				ARQMaxWindow: 8,
				DuplexState:  hf.DuplexFull,
				ALEState:     hf.ALELinked,
				ALEChannel:   "CH-01",
			},
			CanTransmit: true,
		},
	}
}

func TestHandlerRenderDashboardPartialsAndStatic(t *testing.T) {
	prov := &mockProvider{snap: sampleSnapshot()}
	h, err := NewHandler(prov, &mockAuth{enabled: false}, false)
	if err != nil {
		t.Fatalf("NewHandler failed: %v", err)
	}

	// 1. Full dashboard page
	rec := httptest.NewRecorder()
	h.HandleDashboard(rec, httptest.NewRequest(http.MethodGet, "/ui", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /ui, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"/ui/static/js/htmx.min.js",
		"/ui/static/css/dashboard.css",
		"/ui/partials/overview",
		"/ui/partials/peers",
		"/ui/partials/sessions",
		"/ui/partials/hf",
		"10.0.0.2:20000",
		"192.168.1.100:80",
		"<polyline",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("dashboard HTML missing expected fragment %q", want)
		}
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Errorf("expected strict CSP header, got %q", csp)
	}

	// 2. Sessions partial with search filter
	recSess := httptest.NewRecorder()
	h.HandleSessionsPartial(recSess, httptest.NewRequest(http.MethodGet, "/ui/partials/sessions?q=42", nil))
	if recSess.Code != http.StatusOK {
		t.Fatalf("expected 200 on /ui/partials/sessions, got %d", recSess.Code)
	}
	sessBody := recSess.Body.String()
	if !strings.Contains(sessBody, "#42") || strings.Contains(sessBody, "192.168.1.100:80") {
		t.Errorf("expected filter q=42 to match only stream #42, got:\n%s", sessBody)
	}

	// 3. Embedded static assets (htmx.min.js and dashboard.css)
	for _, asset := range []string{"/ui/static/js/htmx.min.js", "/ui/static/css/dashboard.css"} {
		recAsset := httptest.NewRecorder()
		h.ServeStatic(recAsset, httptest.NewRequest(http.MethodGet, asset, nil))
		if recAsset.Code != http.StatusOK || recAsset.Body.Len() < 100 {
			t.Fatalf("expected embedded static asset %s to return 200 with content, got %d (%d bytes)", asset, recAsset.Code, recAsset.Body.Len())
		}
	}
}

func TestHandlerAuthLoginScopesAndLogout(t *testing.T) {
	prov := &mockProvider{snap: sampleSnapshot()}
	auth := &mockAuth{enabled: true, readKey: "read-secret", adminKey: "admin-secret"}
	h, err := NewHandler(prov, auth, true)
	if err != nil {
		t.Fatalf("NewHandler failed: %v", err)
	}

	// 1. Unauthenticated /ui redirects to /ui/login
	rec := httptest.NewRecorder()
	h.HandleDashboard(rec, httptest.NewRequest(http.MethodGet, "/ui", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/ui/login" {
		t.Fatalf("expected 303 redirect to /ui/login, got %d location=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 2. Unauthenticated HTMX partial returns 401 with HX-Redirect
	recPartial := httptest.NewRecorder()
	reqPartial := httptest.NewRequest(http.MethodGet, "/ui/partials/overview", nil)
	reqPartial.Header.Set("HX-Request", "true")
	h.HandleOverviewPartial(recPartial, reqPartial)
	if recPartial.Code != http.StatusUnauthorized || recPartial.Header().Get("HX-Redirect") != "/ui/login" {
		t.Fatalf("expected 401 + HX-Redirect=/ui/login, got %d hx=%q", recPartial.Code, recPartial.Header().Get("HX-Redirect"))
	}

	// 3. Invalid login fails with 401 and records failure
	formBad := url.Values{"api_key": {"wrong-key"}}
	reqBad := httptest.NewRequest(http.MethodPost, "/ui/login", strings.NewReader(formBad.Encode()))
	reqBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recBad := httptest.NewRecorder()
	h.HandleLogin(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized || auth.failures != 1 {
		t.Fatalf("expected 401 and 1 failure, got %d failures=%d", recBad.Code, auth.failures)
	}

	// 4. Valid read-only login sets HttpOnly Secure SameSite=Strict cookie; cannot POST /ui/actions/link
	formRead := url.Values{"api_key": {"read-secret"}}
	reqRead := httptest.NewRequest(http.MethodPost, "/ui/login", strings.NewReader(formRead.Encode()))
	reqRead.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recRead := httptest.NewRecorder()
	h.HandleLogin(recRead, reqRead)
	if recRead.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 after valid read login, got %d", recRead.Code)
	}
	cookies := recRead.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected hardened session cookie, got %+v", cookies)
	}
	readCookie := cookies[0]

	// Read cookie can access partials
	recOv := httptest.NewRecorder()
	reqOv := httptest.NewRequest(http.MethodGet, "/ui/partials/overview", nil)
	reqOv.AddCookie(readCookie)
	h.HandleOverviewPartial(recOv, reqOv)
	if recOv.Code != http.StatusOK {
		t.Fatalf("expected 200 on overview with read cookie, got %d", recOv.Code)
	}

	// Read cookie is forbidden from mutating HF link state
	linkForm := url.Values{"effective_bps": {"2400"}, "ale_state": {"linked"}, "ale_channel": {"CH-09"}}
	reqLinkRead := httptest.NewRequest(http.MethodPost, "/ui/actions/link", strings.NewReader(linkForm.Encode()))
	reqLinkRead.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLinkRead.AddCookie(readCookie)
	recLinkRead := httptest.NewRecorder()
	h.HandleLinkAction(recLinkRead, reqLinkRead)
	if recLinkRead.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for read-only user on /ui/actions/link, got %d", recLinkRead.Code)
	}

	// 5. Admin login succeeds and can update HF link state
	formAdmin := url.Values{"api_key": {"admin-secret"}}
	reqAdmin := httptest.NewRequest(http.MethodPost, "/ui/login", strings.NewReader(formAdmin.Encode()))
	reqAdmin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recAdmin := httptest.NewRecorder()
	h.HandleLogin(recAdmin, reqAdmin)
	adminCookie := recAdmin.Result().Cookies()[0]

	reqLinkAdmin := httptest.NewRequest(http.MethodPost, "/ui/actions/link", strings.NewReader(linkForm.Encode()))
	reqLinkAdmin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLinkAdmin.AddCookie(adminCookie)
	recLinkAdmin := httptest.NewRecorder()
	h.HandleLinkAction(recLinkAdmin, reqLinkAdmin)
	if recLinkAdmin.Code != http.StatusOK {
		t.Fatalf("expected 200 for admin on /ui/actions/link, got %d (%s)", recLinkAdmin.Code, recLinkAdmin.Body.String())
	}
	if prov.lastUpdate == nil || prov.lastUpdate.EffectiveBps == nil || *prov.lastUpdate.EffectiveBps != 2400 {
		t.Fatalf("expected link effective_bps update to 2400, got %+v", prov.lastUpdate)
	}

	// 6. Logout revokes session cookie
	reqLogout := httptest.NewRequest(http.MethodPost, "/ui/logout", nil)
	reqLogout.AddCookie(adminCookie)
	recLogout := httptest.NewRecorder()
	h.HandleLogout(recLogout, reqLogout)
	if recLogout.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 on logout, got %d", recLogout.Code)
	}
	reqAfterLogout := httptest.NewRequest(http.MethodGet, "/ui/partials/overview", nil)
	reqAfterLogout.AddCookie(adminCookie)
	recAfterLogout := httptest.NewRecorder()
	h.HandleOverviewPartial(recAfterLogout, reqAfterLogout)
	if recAfterLogout.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", recAfterLogout.Code)
	}
}

func TestExportStaticSite(t *testing.T) {
	outDir := t.TempDir()
	if err := ExportStaticSite(outDir, sampleSnapshot()); err != nil {
		t.Fatalf("ExportStaticSite failed: %v", err)
	}
	htmlBytes, err := os.ReadFile(filepath.Join(outDir, "index.html")) // #nosec G304 -- test reads from t.TempDir()
	if err != nil {
		t.Fatalf("read exported index.html failed: %v", err)
	}
	if !strings.Contains(string(htmlBytes), "STATIC SNAPSHOT") || !strings.Contains(string(htmlBytes), "10.0.0.2:20000") {
		t.Errorf("exported static HTML missing expected content")
	}
	if _, err := os.Stat(filepath.Join(outDir, "static", "css", "dashboard.css")); err != nil {
		t.Fatalf("expected exported dashboard.css: %v", err)
	}
}
