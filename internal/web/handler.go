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
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"tcp-pep-go/hf"
	"tcp-pep-go/obs"
)

const (
	uiSessionCookieName = "tcp_pep_ui_session"
	uiSessionTTL        = 8 * time.Hour
	uiMaxSessions       = 256
	uiMaxFormBodyBytes  = 8 * 1024
)

// AuthBridge connects the HTMX UI handler to the daemon's APIKeyAuthenticator without cyclic imports.
type AuthBridge interface {
	Enabled() bool
	CheckRateLimit(remoteAddr string) bool
	RecordFailure(remoteAddr string)
	AuthenticateKey(candidate string) (isAdmin bool, ok bool)
	AuthenticateRequestHeader(r *http.Request) (isAdmin bool, ok bool)
}

type uiSession struct {
	isAdmin   bool
	expiresAt time.Time
}

// Handler serves the embedded HTMX monitoring dashboard, HTML partials, and static assets.
type Handler struct {
	provider DataProvider
	auth     AuthBridge
	useTLS   bool
	basePath string

	tmpl     *template.Template
	staticFS http.Handler

	sessMu   sync.RWMutex
	sessions map[string]uiSession
}

// NewHandler compiles embedded HTML templates and creates a ready-to-serve HTMX UI Handler.
func NewHandler(provider DataProvider, auth AuthBridge, useTLS bool) (*Handler, error) {
	tmpl, err := template.New("root").Funcs(templateFuncMap()).ParseFS(
		embeddedFS,
		"templates/*.html",
		"templates/partials/*.html",
	)
	if err != nil {
		return nil, fmt.Errorf("parse embedded HTMX templates: %w", err)
	}

	subStatic, err := fs.Sub(embeddedFS, "static")
	if err != nil {
		return nil, fmt.Errorf("load embedded static FS: %w", err)
	}

	return &Handler{
		provider: provider,
		auth:     auth,
		useTLS:   useTLS,
		basePath: "/ui",
		tmpl:     tmpl,
		staticFS: http.FileServer(http.FS(subStatic)),
		sessions: make(map[string]uiSession),
	}, nil
}

// ClearSessions revokes all active browser UI sessions (e.g., on API key reload).
func (h *Handler) ClearSessions() {
	h.sessMu.Lock()
	clear(h.sessions)
	h.sessMu.Unlock()
}

// ServeStatic serves embedded CSS and htmx.min.js with immutable-friendly cache headers.
func (h *Handler) ServeStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	if h.useTLS {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
	http.StripPrefix(h.basePath+"/static/", h.staticFS).ServeHTTP(w, r)
}

// HandleLogin renders (GET) and processes (POST) the API key login screen when auth is enabled.
func (h *Handler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	h.setHTMLSecurityHeaders(w)
	if !h.authEnabled() {
		http.Redirect(w, r, h.basePath, http.StatusSeeOther)
		return
	}

	switch r.Method {
	case http.MethodGet:
		h.renderTemplate(w, "login.html", LoginPageData{
			Title:      "Sign In - TCP-PEP-GO Monitor",
			TLSEnabled: h.useTLS,
			BasePath:   h.basePath,
		}, http.StatusOK)

	case http.MethodPost:
		remoteIP := extractRemoteIP(r.RemoteAddr)
		if h.auth.CheckRateLimit(r.RemoteAddr) {
			w.Header().Set("Retry-After", "60")
			obs.Audit(r.Context(), "ui_login_rate_limited", slog.String("remote_ip", remoteIP))
			h.renderTemplate(w, "login.html", LoginPageData{
				Title:      "Sign In - TCP-PEP-GO Monitor",
				ErrorMsg:   "Too many authentication failures. Please wait 60 seconds and try again.",
				TLSEnabled: h.useTLS,
				BasePath:   h.basePath,
			}, http.StatusTooManyRequests)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, uiMaxFormBodyBytes)
		if err := r.ParseForm(); err != nil {
			h.renderTemplate(w, "login.html", LoginPageData{
				Title:      "Sign In - TCP-PEP-GO Monitor",
				ErrorMsg:   "Invalid login request.",
				TLSEnabled: h.useTLS,
				BasePath:   h.basePath,
			}, http.StatusBadRequest)
			return
		}

		apiKey := strings.TrimSpace(r.FormValue("api_key"))
		isAdmin, ok := h.auth.AuthenticateKey(apiKey)
		if !ok {
			h.auth.RecordFailure(r.RemoteAddr)
			obs.Audit(r.Context(), "ui_login_failed", slog.String("remote_ip", remoteIP))
			h.renderTemplate(w, "login.html", LoginPageData{
				Title:      "Sign In - TCP-PEP-GO Monitor",
				ErrorMsg:   "Invalid API key.",
				TLSEnabled: h.useTLS,
				BasePath:   h.basePath,
			}, http.StatusUnauthorized)
			return
		}

		token, err := h.issueSession(isAdmin)
		if err != nil {
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		// #nosec G124 -- Secure matches server TLS mode (always true on HTTPS; non-loopback HTTP is fail-closed)
		http.SetCookie(w, &http.Cookie{
			Name:     uiSessionCookieName,
			Value:    token,
			Path:     h.basePath,
			HttpOnly: true,
			Secure:   h.useTLS,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   int(uiSessionTTL.Seconds()),
		})
		obs.Audit(r.Context(), "ui_login_succeeded", slog.Bool("admin_scope", isAdmin))
		http.Redirect(w, r, h.basePath, http.StatusSeeOther)

	default:
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

// HandleLogout revokes the current UI session cookie and redirects to login.
func (h *Handler) HandleLogout(w http.ResponseWriter, r *http.Request) {
	h.setHTMLSecurityHeaders(w)
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if c, err := r.Cookie(uiSessionCookieName); err == nil && c.Value != "" {
		h.sessMu.Lock()
		delete(h.sessions, c.Value)
		h.sessMu.Unlock()
	}
	// #nosec G124 -- Secure matches server TLS mode (always true on HTTPS; non-loopback HTTP is fail-closed)
	http.SetCookie(w, &http.Cookie{
		Name:     uiSessionCookieName,
		Value:    "",
		Path:     h.basePath,
		HttpOnly: true,
		Secure:   h.useTLS,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	http.Redirect(w, r, h.basePath+"/login", http.StatusSeeOther)
}

// HandleDashboard renders the main full-page HTMX dashboard.
func (h *Handler) HandleDashboard(w http.ResponseWriter, r *http.Request) {
	h.setHTMLSecurityHeaders(w)
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	isAdmin, ok := h.authenticateUIRequest(w, r, false)
	if !ok {
		return
	}

	snap := h.provider.Snapshot()
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	matched := filterSessions(snap.Sessions, query)

	page := DashboardPageData{
		Title:       "TCP-PEP-GO Live Monitor",
		Snapshot:    snap,
		Overview:    buildOverviewViewModel(snap),
		Peers:       PeersViewModel{Snapshot: snap},
		Sessions:    SessionsViewModel{Query: query, TotalCount: len(snap.Sessions), MatchedCount: len(matched), Sessions: matched, CollectedAt: snap.CollectedAt.Format("15:04:05")},
		HF:          HFViewModel{Enabled: snap.HF != nil, HF: snap.HF, CanControl: isAdmin},
		AuthEnabled: h.authEnabled(),
		CanControl:  isAdmin,
		BasePath:    h.basePath,
	}
	h.renderTemplate(w, "dashboard.html", page, http.StatusOK)
}

// HandleOverviewPartial renders the 1-second traffic & retransmission KPI + SVG chart partial.
func (h *Handler) HandleOverviewPartial(w http.ResponseWriter, r *http.Request) {
	h.setHTMLSecurityHeaders(w)
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, ok := h.authenticateUIRequest(w, r, true); !ok {
		return
	}
	snap := h.provider.Snapshot()
	h.renderTemplate(w, "overview.html", buildOverviewViewModel(snap), http.StatusOK)
}

// HandlePeersPartial renders the Server <-> Client PEP tunnel connections table partial.
func (h *Handler) HandlePeersPartial(w http.ResponseWriter, r *http.Request) {
	h.setHTMLSecurityHeaders(w)
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, ok := h.authenticateUIRequest(w, r, true); !ok {
		return
	}
	snap := h.provider.Snapshot()
	h.renderTemplate(w, "peers.html", PeersViewModel{Snapshot: snap}, http.StatusOK)
}

// HandleSessionsPartial renders the filterable active sessions table partial.
func (h *Handler) HandleSessionsPartial(w http.ResponseWriter, r *http.Request) {
	h.setHTMLSecurityHeaders(w)
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if _, ok := h.authenticateUIRequest(w, r, true); !ok {
		return
	}
	snap := h.provider.Snapshot()
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	matched := filterSessions(snap.Sessions, query)
	h.renderTemplate(w, "sessions.html", SessionsViewModel{
		Query:        query,
		TotalCount:   len(snap.Sessions),
		MatchedCount: len(matched),
		Sessions:     matched,
		CollectedAt:  snap.CollectedAt.Format("15:04:05"),
	}, http.StatusOK)
}

// HandleHFPartial renders the HF-IP PEP optimization and radio link status partial.
func (h *Handler) HandleHFPartial(w http.ResponseWriter, r *http.Request) {
	h.setHTMLSecurityHeaders(w)
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	isAdmin, ok := h.authenticateUIRequest(w, r, true)
	if !ok {
		return
	}
	snap := h.provider.Snapshot()
	h.renderTemplate(w, "hf_panel.html", HFViewModel{
		Enabled:    snap.HF != nil,
		HF:         snap.HF,
		CanControl: isAdmin,
	}, http.StatusOK)
}

// HandleLinkAction handles RoleAdmin HTMX link-state updates from the HF control form.
func (h *Handler) HandleLinkAction(w http.ResponseWriter, r *http.Request) {
	h.setHTMLSecurityHeaders(w)
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	isAdmin, ok := h.authenticateUIRequest(w, r, true)
	if !ok {
		return
	}
	if !isAdmin {
		http.Error(w, "Forbidden: admin scope required", http.StatusForbidden)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, uiMaxFormBodyBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form submission", http.StatusBadRequest)
		return
	}

	var req LinkUpdateRequest
	if bpsStr := strings.TrimSpace(r.FormValue("effective_bps")); bpsStr != "" {
		bps, err := strconv.Atoi(bpsStr)
		if err != nil || bps < 0 {
			snap := h.provider.Snapshot()
			h.renderTemplate(w, "hf_panel.html", HFViewModel{
				Enabled:     snap.HF != nil,
				HF:          snap.HF,
				CanControl:  true,
				ErrorNotice: "Invalid effective_bps value.",
			}, http.StatusBadRequest)
			return
		}
		req.EffectiveBps = &bps
	}
	if aleStr := strings.TrimSpace(r.FormValue("ale_state")); aleStr != "" {
		ale := hf.ALEState(aleStr)
		switch ale {
		case hf.ALELinked, hf.ALEScanning, hf.ALECalling, hf.ALESwitching, hf.ALEDisconnected:
			req.ALEState = &ale
		default:
			snap := h.provider.Snapshot()
			h.renderTemplate(w, "hf_panel.html", HFViewModel{
				Enabled:     snap.HF != nil,
				HF:          snap.HF,
				CanControl:  true,
				ErrorNotice: "Unsupported ALE state.",
			}, http.StatusBadRequest)
			return
		}
	}
	req.ALEChannel = strings.TrimSpace(r.FormValue("ale_channel"))

	updated, err := h.provider.UpdateLink(req)
	if err != nil {
		snap := h.provider.Snapshot()
		h.renderTemplate(w, "hf_panel.html", HFViewModel{
			Enabled:     snap.HF != nil,
			HF:          snap.HF,
			CanControl:  true,
			ErrorNotice: "Failed to update HF link state.",
		}, http.StatusBadRequest)
		return
	}

	if updated != nil {
		obs.Audit(r.Context(), "ui_hf_link_control_updated",
			slog.String("remote_ip", extractRemoteIP(r.RemoteAddr)),
			slog.Int("effective_bps", updated.EffectiveBps),
			slog.String("ale_state", string(updated.ALEState)),
			slog.String("ale_channel", updated.ALEChannel),
		)
	}

	snap := h.provider.Snapshot()
	h.renderTemplate(w, "hf_panel.html", HFViewModel{
		Enabled:      snap.HF != nil,
		HF:           snap.HF,
		CanControl:   true,
		StatusNotice: "HF radio link state updated.",
	}, http.StatusOK)
}

func extractRemoteIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

func (h *Handler) authEnabled() bool {
	return h.auth != nil && h.auth.Enabled()
}

func (h *Handler) authenticateUIRequest(w http.ResponseWriter, r *http.Request, isPartial bool) (bool, bool) {
	if !h.authEnabled() {
		return true, true
	}

	// 1. Check HttpOnly UI session cookie
	if c, err := r.Cookie(uiSessionCookieName); err == nil && c.Value != "" {
		now := time.Now()
		h.sessMu.RLock()
		sess, exists := h.sessions[c.Value]
		h.sessMu.RUnlock()
		if exists && now.Before(sess.expiresAt) {
			return sess.isAdmin, true
		}
		if exists {
			h.sessMu.Lock()
			delete(h.sessions, c.Value)
			h.sessMu.Unlock()
		}
	}

	// 2. Fallback to standard Authorization: Bearer / X-API-Key headers
	if isAdmin, ok := h.auth.AuthenticateRequestHeader(r); ok {
		return isAdmin, true
	}

	if isPartial {
		if strings.EqualFold(r.Header.Get("HX-Request"), "true") {
			w.Header().Set("HX-Redirect", h.basePath+"/login")
		}
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return false, false
	}

	http.Redirect(w, r, h.basePath+"/login", http.StatusSeeOther)
	return false, false
}

func (h *Handler) issueSession(isAdmin bool) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", errors.New("generate UI session token failed")
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	now := time.Now()

	h.sessMu.Lock()
	defer h.sessMu.Unlock()

	for k, s := range h.sessions {
		if now.After(s.expiresAt) {
			delete(h.sessions, k)
		}
	}
	// Cap total concurrent UI sessions to prevent memory exhaustion.
	for len(h.sessions) >= uiMaxSessions {
		for k := range h.sessions {
			delete(h.sessions, k)
			break
		}
	}
	h.sessions[token] = uiSession{
		isAdmin:   isAdmin,
		expiresAt: now.Add(uiSessionTTL),
	}
	return token, nil
}

func (h *Handler) setHTMLSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
	if h.useTLS {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
}

func (h *Handler) renderTemplate(w http.ResponseWriter, name string, data any, status int) {
	var buf bytes.Buffer
	if err := h.tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		http.Error(w, "Template rendering error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
