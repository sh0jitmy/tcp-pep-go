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
	"crypto/tls"
	"encoding/json"
	"errors"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/pprof"
	"strings"
	"time"

	"tcp-pep-go/hf"
	"tcp-pep-go/internal/web"
	"tcp-pep-go/obs"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

const (
	httpReadHeaderTimeout = 5 * time.Second
	httpReadTimeout       = 10 * time.Second
	httpWriteTimeout      = 10 * time.Second
	httpIdleTimeout       = 60 * time.Second
	httpMaxLinkBodyBytes  = 16 * 1024
)

// HFEngineProvider is an optional interface implemented by PEP instances with HF-IP support.
type HFEngineProvider interface {
	GetHFEngine() *hf.Engine
}

// HTTPServer implements the built-in HTTP/HTTPS server to expose live PEP statistics as JSON
// and an embedded HTMX web monitoring dashboard at /ui.
type HTTPServer struct {
	addr         string
	peps         []PEPInstance
	certFile     string
	keyFile      string
	tlsMgr       *TLSManager
	ownsTLSMgr   bool
	auth         *APIKeyAuthenticator
	telemetry    *obs.Telemetry
	pprofEnabled bool
	startedAt    time.Time
	tracker      *MonitorTracker
	uiHandler    *web.Handler
	server       *http.Server
	ln           net.Listener
}

// NewHTTPServer instantiates a new HTTPServer monitoring daemon.
func NewHTTPServer(addr string, certFile, keyFile string, peps ...PEPInstance) *HTTPServer {
	return &HTTPServer{
		addr:      addr,
		certFile:  certFile,
		keyFile:   keyFile,
		peps:      peps,
		startedAt: time.Now(),
	}
}

// SetTLSManager attaches a TLSManager (auto-managed or hot-reloadable external cert) before Start().
func (s *HTTPServer) SetTLSManager(mgr *TLSManager) {
	s.tlsMgr = mgr
	s.ownsTLSMgr = false
}

// SetAuthenticator attaches an APIKeyAuthenticator for Bearer / X-API-Key authentication before Start().
func (s *HTTPServer) SetAuthenticator(auth *APIKeyAuthenticator) {
	s.auth = auth
}

// SetTelemetry attaches OpenTelemetry tracing and metrics instrumentation before Start().
func (s *HTTPServer) SetTelemetry(t *obs.Telemetry) {
	s.telemetry = t
}

// EnablePprof enables RoleAdmin-protected /debug/pprof/* profiling handlers on the private mux before Start().
func (s *HTTPServer) EnablePprof() {
	s.pprofEnabled = true
}

// TLSEnabled reports whether TLS is configured on this server.
func (s *HTTPServer) TLSEnabled() bool {
	return s.tlsMgr != nil || (s.certFile != "" && s.keyFile != "")
}

// ReloadSecurity reloads TLS certificates and API keys without interrupting active connections.
func (s *HTTPServer) ReloadSecurity() error {
	if s.tlsMgr != nil {
		if err := s.tlsMgr.Reload(); err != nil {
			return err
		}
	}
	if s.auth != nil {
		if err := s.auth.Reload(); err != nil {
			return err
		}
	}
	return nil
}

// Start listens on the configured address and runs the hardened HTTP/HTTPS request multiplexer.
func (s *HTTPServer) Start() error {
	// If certFile/keyFile were passed directly to NewHTTPServer, wrap them with TLSManager for TLS 1.2+ & hot reload.
	if s.tlsMgr == nil && (s.certFile != "" || s.keyFile != "") {
		mgr, err := NewTLSManager(TLSConfig{
			CertFile: s.certFile,
			KeyFile:  s.keyFile,
		})
		if err != nil {
			return err
		}
		s.tlsMgr = mgr
		s.ownsTLSMgr = true
	}

	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		if s.ownsTLSMgr && s.tlsMgr != nil {
			s.tlsMgr.Close()
		}
		return err
	}
	s.ln = ln
	s.addr = ln.Addr().String()

	useTLS := s.tlsMgr != nil

	s.tracker = NewMonitorTracker(
		s.peps,
		s.startedAt,
		func() bool { return useTLS },
		func() bool { return s.auth != nil && s.auth.Enabled() },
		func() bool { return s.telemetry != nil && s.telemetry.OTLPEnabled() },
		s.firstHFEngine,
	)
	s.tracker.Start()

	uiHandler, uiErr := web.NewHandler(
		&httpMonitorProvider{server: s},
		&httpAuthBridge{auth: s.auth},
		useTLS,
	)
	if uiErr != nil {
		s.tracker.Stop()
		_ = ln.Close()
		if s.ownsTLSMgr && s.tlsMgr != nil {
			s.tlsMgr.Close()
		}
		return uiErr
	}
	s.uiHandler = uiHandler

	if s.telemetry != nil {
		if s.auth != nil {
			s.auth.SetTelemetry(s.telemetry)
		}
		if err := s.telemetry.RegisterPEPObservables(s.collectPEPObservables); err != nil {
			log.Printf("[HTTPServer] Failed to register OTel PEP observables: %v", err)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.withObservability("/", RoleRead, useTLS, s.handleStats))
	mux.HandleFunc("/stats", s.withObservability("/stats", RoleRead, useTLS, s.handleStats))
	mux.HandleFunc("/api/monitor", s.withObservability("/api/monitor", RoleRead, useTLS, s.handleMonitorSnapshot))
	mux.HandleFunc("/metrics/hf", s.withObservability("/metrics/hf", RoleRead, useTLS, s.handleHFMetrics))
	mux.HandleFunc("/link", s.withLinkObservability(useTLS, s.handleLinkControl))
	mux.HandleFunc("/healthz", s.withObservability("/healthz", RoleRead, useTLS, s.handleHealthz))

	// Embedded HTMX Web Dashboard routes (/ui)
	mux.HandleFunc("/ui", s.wrapTelemetryAndLog("/ui", s.uiHandler.HandleDashboard))
	mux.HandleFunc("/ui/", s.wrapTelemetryAndLog("/ui", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ui/" {
			http.NotFound(w, r)
			return
		}
		s.uiHandler.HandleDashboard(w, r)
	}))
	mux.HandleFunc("/ui/login", s.wrapTelemetryAndLog("/ui/login", s.uiHandler.HandleLogin))
	mux.HandleFunc("/ui/logout", s.wrapTelemetryAndLog("/ui/logout", s.uiHandler.HandleLogout))
	mux.HandleFunc("/ui/static/", s.wrapTelemetryAndLog("/ui/static", s.uiHandler.ServeStatic))
	mux.HandleFunc("/ui/partials/overview", s.wrapTelemetryAndLog("/ui/partials/overview", s.uiHandler.HandleOverviewPartial))
	mux.HandleFunc("/ui/partials/peers", s.wrapTelemetryAndLog("/ui/partials/peers", s.uiHandler.HandlePeersPartial))
	mux.HandleFunc("/ui/partials/sessions", s.wrapTelemetryAndLog("/ui/partials/sessions", s.uiHandler.HandleSessionsPartial))
	mux.HandleFunc("/ui/partials/hf", s.wrapTelemetryAndLog("/ui/partials/hf", s.uiHandler.HandleHFPartial))
	mux.HandleFunc("/ui/actions/link", s.wrapTelemetryAndLog("/ui/actions/link", s.uiHandler.HandleLinkAction))

	if s.pprofEnabled {
		mux.HandleFunc("/debug/pprof/", s.withObservability("/debug/pprof", RoleAdmin, useTLS, pprof.Index))
		mux.HandleFunc("/debug/pprof/cmdline", s.withObservability("/debug/pprof", RoleAdmin, useTLS, pprof.Cmdline))
		mux.HandleFunc("/debug/pprof/profile", s.withObservability("/debug/pprof", RoleAdmin, useTLS, pprof.Profile))
		mux.HandleFunc("/debug/pprof/symbol", s.withObservability("/debug/pprof", RoleAdmin, useTLS, pprof.Symbol))
		mux.HandleFunc("/debug/pprof/trace", s.withObservability("/debug/pprof", RoleAdmin, useTLS, pprof.Trace))
	}

	s.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: httpReadHeaderTimeout,
		ReadTimeout:       httpReadTimeout,
		WriteTimeout:      httpWriteTimeout,
		IdleTimeout:       httpIdleTimeout,
		MaxHeaderBytes:    64 * 1024,
	}

	serveLn := ln
	if useTLS {
		tlsCfg := s.tlsMgr.TLSServerConfig()
		s.server.TLSConfig = tlsCfg
		serveLn = tls.NewListener(ln, tlsCfg)
	}

	go func() {
		slog.Info("starting monitoring HTTP server",
			slog.String("addr", s.addr),
			slog.Bool("tls", useTLS),
			slog.Bool("auth", s.auth != nil && s.auth.Enabled()),
			slog.Bool("pprof", s.pprofEnabled),
			slog.Bool("otel_otlp", s.telemetry != nil && s.telemetry.OTLPEnabled()),
		)
		serveErr := s.server.Serve(serveLn)
		if serveErr != nil && !strings.Contains(serveErr.Error(), "use of closed network connection") {
			log.Printf("[HTTPServer] Server stopped with error: %v", serveErr)
		}
	}()

	return nil
}

// Stop shuts down the embedded HTTP server, closes its TCP listener socket, and stops owned TLS watchers.
func (s *HTTPServer) Stop() {
	if s.tracker != nil {
		s.tracker.Stop()
	}
	if s.server != nil {
		_ = s.server.Close()
	}
	if s.ln != nil {
		_ = s.ln.Close()
	}
	if s.ownsTLSMgr && s.tlsMgr != nil {
		s.tlsMgr.Close()
	}
}

// SampleMonitorNow triggers an immediate monitor telemetry sample (useful in tests).
func (s *HTTPServer) SampleMonitorNow() web.DashboardSnapshot {
	if s.tracker == nil {
		return web.DashboardSnapshot{}
	}
	return s.tracker.SampleNow()
}

type statusRecorder struct {
	http.ResponseWriter
	statusCode int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.statusCode = code
	sr.ResponseWriter.WriteHeader(code)
}

func (s *HTTPServer) withObservability(route string, role AuthRole, useTLS bool, next http.HandlerFunc) http.HandlerFunc {
	secured := func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w, useTLS)
		next(w, r)
	}
	if s.auth != nil && s.auth.Enabled() {
		secured = s.auth.WrapHTTP(role, secured)
	}
	return s.wrapTelemetryAndLog(route, secured)
}

func (s *HTTPServer) withLinkObservability(useTLS bool, next http.HandlerFunc) http.HandlerFunc {
	readSecured := func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w, useTLS)
		next(w, r)
	}
	adminSecured := func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w, useTLS)
		next(w, r)
	}
	if s.auth != nil && s.auth.Enabled() {
		readSecured = s.auth.WrapHTTP(RoleRead, readSecured)
		adminSecured = s.auth.WrapHTTP(RoleAdmin, adminSecured)
	}
	return s.wrapTelemetryAndLog("/link", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			adminSecured(w, r)
			return
		}
		readSecured(w, r)
	})
}

func (s *HTTPServer) wrapTelemetryAndLog(route string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ctx, span := s.telemetry.StartHTTPSpan(r, route)
		defer span.End()

		if sc := span.SpanContext(); sc.IsValid() {
			w.Header().Set("X-Trace-ID", sc.TraceID().String())
		} else {
			tid := r.Header.Get("X-Request-ID")
			if tid == "" {
				tid = obs.NewTraceID()
			}
			ctx = obs.WithTraceID(ctx, tid)
			w.Header().Set("X-Trace-ID", tid)
		}

		rec := &statusRecorder{ResponseWriter: w, statusCode: http.StatusOK}
		next(rec, r.WithContext(ctx))

		dur := time.Since(start)
		span.SetAttributes(attribute.Int("http.response.status_code", rec.statusCode))
		if rec.statusCode >= http.StatusInternalServerError {
			span.SetStatus(codes.Error, http.StatusText(rec.statusCode))
		}
		s.telemetry.RecordHTTPRequest(ctx, r.Method, route, rec.statusCode, dur)

		slog.DebugContext(ctx, "http request completed",
			slog.String("method", r.Method),
			slog.String("route", route),
			slog.Int("status", rec.statusCode),
			slog.Float64("duration_ms", float64(dur.Microseconds())/1000.0),
			slog.String("remote_ip", extractRemoteIP(r.RemoteAddr)),
		)
	}
}

func (s *HTTPServer) collectPEPObservables() obs.PEPMetricsSnapshot {
	var out obs.PEPMetricsSnapshot
	for _, pep := range s.peps {
		sessions := pep.GetSessions()
		out.ActiveSessions += int64(len(sessions))
		for _, sess := range sessions {
			st := sess.GetMonitorStats()
			out.TxBytesTotal += safeUint64ToInt64(st.TxBytes)
			out.RxBytesTotal += safeUint64ToInt64(st.RxBytes)
			out.TxPacketsTotal += safeUint64ToInt64(st.TxPackets)
			out.RxPacketsTotal += safeUint64ToInt64(st.RxPackets)
			out.RetransTotal += safeUint64ToInt64(st.TxRetransmissions)
		}
	}
	if eng := s.firstHFEngine(); eng != nil {
		snap := eng.Metrics.Snapshot()
		link := eng.Link.Snapshot()
		out.HF = &snap
		out.Link = &link
	}
	return out
}

func safeUint64ToInt64(v uint64) int64 {
	const maxI64 = uint64(1<<63 - 1)
	if v > maxI64 {
		return int64(maxI64)
	}
	// #nosec G115 -- clamped to math.MaxInt64 above
	return int64(v)
}

func (s *HTTPServer) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":         "ok",
		"uptime_seconds": time.Since(s.startedAt).Seconds(),
		"otel_otlp":      s.telemetry != nil && s.telemetry.OTLPEnabled(),
	})
}

func setSecurityHeaders(w http.ResponseWriter, useTLS bool) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	if useTLS {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
}

// Addr returns the resolved local address (host:port) the embedded server is listening on.
func (s *HTTPServer) Addr() string {
	return s.addr
}

func (s *HTTPServer) handleStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	allStats := make(map[uint16]SessionStats)
	for _, pep := range s.peps {
		for id, sess := range pep.GetSessions() {
			allStats[id] = sess.GetMonitorStats()
		}
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(allStats); err != nil {
		log.Printf("[HTTPServer] Failed to encode JSON: %v", err)
	}
}

func (s *HTTPServer) firstHFEngine() *hf.Engine {
	for _, pep := range s.peps {
		if provider, ok := pep.(HFEngineProvider); ok {
			if eng := provider.GetHFEngine(); eng != nil {
				return eng
			}
		}
	}
	return nil
}

// handleHFMetrics exposes HF-IP PEP bandwidth reduction, discard, and link state metrics (REQ-OBS-01).
func (s *HTTPServer) handleHFMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	eng := s.firstHFEngine()
	if eng == nil {
		http.Error(w, "HF engine not enabled", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(eng.Metrics.Snapshot()); err != nil {
		log.Printf("[HTTPServer] Failed to encode HF metrics JSON: %v", err)
	}
}

type linkControlPayload struct {
	EffectiveBps *int            `json:"effective_bps,omitempty"`
	Modulation   string          `json:"modulation,omitempty"`
	SNR          float64         `json:"snr_db,omitempty"`
	ARQState     *hf.ARQState    `json:"arq_state,omitempty"`
	ARQInFlight  int             `json:"arq_in_flight,omitempty"`
	ARQMaxWindow *int            `json:"arq_max_window,omitempty"`
	DuplexState  *hf.DuplexState `json:"duplex_state,omitempty"`
	TXOppBytes   int             `json:"tx_opp_bytes,omitempty"`
	TXOppMs      int             `json:"tx_opp_ms,omitempty"`
	ALEState     *hf.ALEState    `json:"ale_state,omitempty"`
	ALEChannel   string          `json:"ale_channel,omitempty"`
}

// handleLinkControl inspects (GET) or updates (POST) live HF link / ARQ / Half-Duplex / ALE state (REQ-LNK-01..04).
func (s *HTTPServer) handleLinkControl(w http.ResponseWriter, r *http.Request) {
	eng := s.firstHFEngine()
	if eng == nil {
		http.Error(w, "HF engine not enabled", http.StatusNotFound)
		return
	}

	switch r.Method {
	case http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(eng.Link.Snapshot()); err != nil {
			log.Printf("[HTTPServer] Failed to encode link state JSON: %v", err)
		}
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, httpMaxLinkBodyBytes)
		var req linkControlPayload
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid JSON payload", http.StatusBadRequest)
			return
		}
		if req.EffectiveBps != nil {
			eng.Link.UpdateRate(*req.EffectiveBps, req.Modulation, req.SNR)
		}
		if req.ARQState != nil {
			maxWin := -1
			if req.ARQMaxWindow != nil {
				maxWin = *req.ARQMaxWindow
			}
			eng.Link.SetARQState(*req.ARQState, req.ARQInFlight, maxWin)
		}
		if req.DuplexState != nil {
			eng.Link.SetDuplexState(*req.DuplexState, req.TXOppBytes, time.Duration(req.TXOppMs)*time.Millisecond)
		}
		if req.ALEState != nil {
			eng.Link.SetALEState(*req.ALEState, req.ALEChannel)
		}
		snap := eng.Link.Snapshot()
		obs.Audit(r.Context(), "hf_link_control_updated",
			slog.String("remote_ip", extractRemoteIP(r.RemoteAddr)),
			slog.Int("effective_bps", snap.EffectiveBps),
			slog.String("arq_state", string(snap.ARQState)),
			slog.String("duplex_state", string(snap.DuplexState)),
			slog.String("ale_state", string(snap.ALEState)),
			slog.String("ale_channel", snap.ALEChannel),
		)
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(snap); err != nil {
			log.Printf("[HTTPServer] Failed to encode updated link state JSON: %v", err)
		}
	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *HTTPServer) handleMonitorSnapshot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(s.tracker.Snapshot()); err != nil {
		log.Printf("[HTTPServer] Failed to encode monitor snapshot JSON: %v", err)
	}
}

type httpMonitorProvider struct {
	server *HTTPServer
}

func (p *httpMonitorProvider) Snapshot() web.DashboardSnapshot {
	return p.server.tracker.Snapshot()
}

func (p *httpMonitorProvider) UpdateLink(req web.LinkUpdateRequest) (*hf.LinkState, error) {
	eng := p.server.firstHFEngine()
	if eng == nil {
		return nil, errors.New("HF engine not enabled")
	}
	if req.EffectiveBps != nil {
		eng.Link.UpdateRate(*req.EffectiveBps, req.Modulation, req.SNR)
	}
	if req.ARQState != nil {
		eng.Link.SetARQState(*req.ARQState, 0, -1)
	}
	if req.DuplexState != nil {
		eng.Link.SetDuplexState(*req.DuplexState, 0, 0)
	}
	if req.ALEState != nil {
		eng.Link.SetALEState(*req.ALEState, req.ALEChannel)
	}
	snap := eng.Link.Snapshot()
	return &snap, nil
}

type httpAuthBridge struct {
	auth *APIKeyAuthenticator
}

func (b *httpAuthBridge) Enabled() bool {
	return b.auth != nil && b.auth.Enabled()
}

func (b *httpAuthBridge) CheckRateLimit(remoteAddr string) bool {
	if b.auth == nil {
		return false
	}
	return b.auth.CheckRateLimit(remoteAddr)
}

func (b *httpAuthBridge) RecordFailure(remoteAddr string) {
	if b.auth != nil {
		b.auth.RecordFailure(remoteAddr)
	}
}

func (b *httpAuthBridge) AuthenticateKey(candidate string) (bool, bool) {
	if b.auth == nil || !b.auth.Enabled() {
		return true, true
	}
	role, ok := b.auth.Authenticate(candidate)
	if !ok {
		return false, false
	}
	return role >= RoleAdmin, true
}

func (b *httpAuthBridge) AuthenticateRequestHeader(r *http.Request) (bool, bool) {
	if b.auth == nil || !b.auth.Enabled() {
		return true, true
	}
	if b.auth.CheckRateLimit(r.RemoteAddr) {
		return false, false
	}
	key := ExtractHTTPAPIKey(r)
	if key == "" {
		return false, false
	}
	role, ok := b.auth.Authenticate(key)
	if !ok {
		b.auth.RecordFailure(r.RemoteAddr)
		return false, false
	}
	return role >= RoleAdmin, true
}
